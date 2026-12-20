//! The 160-bit leanXMSS pin (lean_xmss_160) against the known answers of leanVM's merged 160-bit change.
//!
//! leanEthereum/leanVM#1182 ("leanXMSS and leanSPHINCS at 160 bits") merged on 15 Dec 2026 as
//! f8e8dad18eee9f80a6f8db914330e2791a1de0e0 (pull request head 1c463adf958ad4c92903022507043f9f0e426c92). This crate
//! pins the fork commit 0f4c99b4 (the pull request at 54f18e6c plus the parallel, resumable key build). The two files in
//! conformance/pq-sig/leanxmss160/ are copied unchanged from crates/lean_xmss/tests/lean_xmss/ at the merge commit
//! (MIT or Apache-2.0, as leanVM); their sha256 are in conformance/pq-sig/leanxmss160/SOURCE.md.
//!
//! If the pin moves (to the merge commit, or to a later leanVM commit), these tests show whether the keys and the
//! signatures stay the same bytes: the known answer verifies, every one-byte change and both off-target digit sums are
//! refused, and the pruned public keys of upstream's pinned list come out the same from the serial and the parallel
//! build.
#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::unwrap_used)] // test code: a panic is the failure signal

use lean_xmss_160::{
    verify, LeafIndex, LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, Message,
    MESSAGE_LEN, PUB_KEY_SIZE, SECRET_KEY_LEN, SIG_SIZE,
};

const KNOWN_ANSWER: &str = include_str!("../../../conformance/pq-sig/leanxmss160/known_answer.hex");
const KNOWN_ANSWER_REJECTS: &str =
    include_str!("../../../conformance/pq-sig/leanxmss160/known_answer_rejects.hex");
/// The leaf index of upstream's known answer (crates/lean_xmss/src/scheme.rs, KNOWN_LEAF_INDEX).
const KNOWN_LEAF_INDEX: LeafIndex = 0xA5C3_7E19;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0, "even number of hex digits");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Upstream's known message: byte i is 7 i + 3 mod 256 (crates/lean_xmss/src/scheme.rs, known_seed_and_message).
fn known_message() -> Message {
    core::array::from_fn(|i| u8::try_from((7 * i + 3) % 256).expect("below 256"))
}

fn known_answer() -> (LeanXmssPublicKey, LeanXmssSignature) {
    let mut lines = KNOWN_ANSWER.lines();
    let pk: [u8; PUB_KEY_SIZE] = unhex(lines.next().expect("public key line"))
        .try_into()
        .expect("40-byte key");
    let sig: [u8; SIG_SIZE] = unhex(lines.next().expect("signature line"))
        .try_into()
        .expect("2,264-byte signature");
    assert!(lines.next().is_none(), "two lines");
    (
        LeanXmssPublicKey::from_bytes(&pk),
        LeanXmssSignature::from_bytes(&sig),
    )
}

#[test]
fn the_pin_has_the_merged_sizes() {
    assert_eq!(
        (PUB_KEY_SIZE, SIG_SIZE, MESSAGE_LEN, SECRET_KEY_LEN),
        (40, 2_264, 40, 32)
    );
}

#[test]
fn the_merged_known_answer_verifies_on_the_pin() {
    let (pk, sig) = known_answer();
    assert_eq!(sig.leaf_index(), KNOWN_LEAF_INDEX);
    assert!(verify(&pk, &known_message(), &sig));
    // the encoding round-trips byte for byte
    let bytes = unhex(KNOWN_ANSWER.lines().nth(1).expect("signature line"));
    assert_eq!(sig.to_bytes().as_slice(), bytes.as_slice());
    let mut other = known_message();
    other[0] ^= 1;
    assert!(!verify(&pk, &other, &sig));
}

#[test]
fn the_merged_reject_cases_are_refused_on_the_pin() {
    let (pk, sig) = known_answer();
    let known = [
        &pk.to_bytes()[..],
        &known_message()[..],
        &sig.to_bytes()[..],
    ]
    .concat();
    let mut names = Vec::new();
    for line in KNOWN_ANSWER_REJECTS.lines() {
        let (name, hex) = line.split_once(' ').expect("name then hex");
        let case = unhex(hex);
        assert_eq!(
            case.len(),
            known.len(),
            "{name}: key, message and signature"
        );
        let (case_pk, rest) = case.split_at(PUB_KEY_SIZE);
        let (case_message, case_sig) = rest.split_at(MESSAGE_LEN);
        let case_pk = LeanXmssPublicKey::from_bytes(case_pk.try_into().expect("key"));
        let case_message: Message = case_message.try_into().expect("message");
        let case_sig = LeanXmssSignature::from_bytes(case_sig.try_into().expect("signature"));
        assert!(
            !verify(&case_pk, &case_message, &case_sig),
            "{name} verified"
        );
        if !name.starts_with("digit_sum") {
            let changed = case.iter().zip(&known).filter(|(a, b)| a != b).count();
            assert_eq!(changed, 1, "{name}: one byte changed");
        }
        names.push(name.to_owned());
    }
    assert_eq!(
        names,
        [
            "leaf_index",
            "randomizer",
            "first_chain_value",
            "last_chain_value",
            "first_path_node",
            "last_path_node",
            "root",
            "public_param",
            "message",
            "digit_sum_159",
            "digit_sum_161",
        ]
    );
}

/// Upstream's pinned pruned public keys (crates/lean_xmss/tests/lean_xmss/scheme.rs, pruned_public_keys_are_pinned at
/// the merge commit): seed [k; 32] over the k-th range. The fork's parallel build must give the same keys.
#[test]
fn the_merged_pruned_public_keys_come_out_of_the_serial_and_the_parallel_build() {
    let ranges = [7..=7, 0..=2, 1020..=1030, u32::MAX - 2..=u32::MAX];
    let expected = [
        "a8a8164029a65b6b2a277dcb41826914e4153709e077f0fb6b50d82478e52eb65557077379d41c8b",
        "e67bfa1be001ebb8a853531842c2d0623f11c080759263eb242695d39f49223722d55669ecb8d0ee",
        "aa8c1740a128259bd31393dcbf6d160700cc29d356f6061df4b27a7e77175d22869e082d720fac32",
        "d922b715dfdab85b5cfc05de667411a3c557a71ed596bb428b64c308bc2646d43d3799927530d739",
    ];
    for (k, (range, want)) in ranges.into_iter().zip(expected).enumerate() {
        let seed = [u8::try_from(k).expect("small"); SECRET_KEY_LEN];
        let serial =
            LeanXmssExpandedSecretKey::pruned(&seed, range.clone()).expect("non-empty range");
        assert_eq!(
            serial.public_key().to_bytes().as_slice(),
            unhex(want).as_slice(),
            "serial {range:?}"
        );
        for threads in [1, 3] {
            let parallel = LeanXmssExpandedSecretKey::pruned_parallel(
                &seed,
                range.clone(),
                threads,
                None,
                &mut |_: &lean_xmss_160::BuildProgress<'_>| true,
            )
            .expect("parallel build");
            assert_eq!(
                parallel.public_key(),
                serial.public_key(),
                "parallel {range:?} on {threads} threads"
            );
        }
    }
}
