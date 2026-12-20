//! leanSPHINCS lab verifier (`src/lean_sphincs.rs`): the EthLib `c4474ed4` verify cases as
//! carried by leanVM `92a97c91` (`testdata/lean-sphincs/ethlib-c4474ed4.tsv`), plus tamper cases.
//! The parameter set is provisional upstream. These tests say the lab verifier agrees with those
//! vectors, nothing about the scheme's security.

#[allow(dead_code)]
#[path = "../src/lean_sphincs.rs"]
mod lean_sphincs;

use lean_sphincs::{verify, SIG_LEN};

struct Case {
    name: String,
    expected: Option<bool>,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let h = |s: &str| alloy_primitives::hex::decode(s).expect("hex");
    include_str!("../testdata/lean-sphincs/ethlib-c4474ed4.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Case {
                name: f[0].into(),
                expected: match f[1] {
                    "true" => Some(true),
                    "false" => Some(false),
                    "null" => None,
                    o => panic!("output {o}"),
                },
                pk: h(f[2]),
                msg: h(f[3]),
                sig: h(f[4]),
            }
        })
        .collect()
}

fn valid() -> Case {
    cases()
        .into_iter()
        .find(|c| c.name == "verify_valid_known_answer")
        .unwrap()
}

#[test]
fn ethlib_verify_cases() {
    let all = cases();
    assert_eq!(all.len(), 26);
    assert_eq!(all.iter().filter(|c| c.expected == Some(true)).count(), 3);
    for c in &all {
        // A rejected input (output null) is false, never a panic.
        let want = c.expected.unwrap_or(false);
        assert_eq!(verify(&c.pk, &c.msg, &c.sig), want, "{}", c.name);
    }
}

#[test]
fn any_other_length_is_false() {
    let c = valid();
    assert!(verify(&c.pk, &c.msg, &c.sig));
    assert_eq!(c.sig.len(), SIG_LEN);
    for n in [0, 1, SIG_LEN - 1, SIG_LEN + 1, 2 * SIG_LEN] {
        let mut s = c.sig.clone();
        s.resize(n, 0);
        assert!(!verify(&c.pk, &c.msg, &s), "sig {n}");
    }
    for n in [0, 31, 33] {
        let mut k = c.pk.clone();
        k.resize(n, 0);
        assert!(!verify(&k, &c.msg, &c.sig), "pk {n}");
        let mut m = c.msg.clone();
        m.resize(n, 0);
        assert!(!verify(&c.pk, &m, &c.sig), "msg {n}");
    }
}

/// One bit flipped in every 7th byte of the signature (a prime stride, so every field and
/// every offset within a 16-byte value is hit), in every byte of the key and the message: all false.
#[test]
fn a_flipped_bit_is_false() {
    let c = valid();
    for i in (0..SIG_LEN).step_by(7) {
        let mut s = c.sig.clone();
        s[i] ^= 1 << (i % 8);
        assert!(!verify(&c.pk, &c.msg, &s), "sig byte {i}");
    }
    for i in 0..32 {
        let (mut pk, mut m) = (c.pk.clone(), c.msg.clone());
        pk[i] ^= 0x80;
        m[i] ^= 0x01;
        assert!(!verify(&pk, &c.msg, &c.sig), "pk byte {i}");
        assert!(!verify(&c.pk, &m, &c.sig), "msg byte {i}");
    }
}

/// A valid signature does not verify under another valid case's key.
#[test]
fn wrong_key_is_false() {
    let v: Vec<Case> = cases()
        .into_iter()
        .filter(|c| c.expected == Some(true))
        .collect();
    for a in &v {
        for b in v.iter().filter(|b| b.pk != a.pk) {
            assert!(
                !verify(&b.pk, &a.msg, &a.sig),
                "{} under {}",
                a.name,
                b.name
            );
        }
    }
}

/// The lab signer (`lean_sphincs::sign`, test only) makes signatures the lab verifier accepts for
/// its own key, binds the message, and gives the same bytes for the same inputs.
#[test]
fn lab_signer_round_trips() {
    let key = lean_sphincs::sign::Key::new([7; 32], [9; 16]);
    let pk = key.public();
    let msg = [0x42u8; 32];
    let sig = key.sign(&msg);
    assert_eq!(sig.len(), SIG_LEN);
    assert!(verify(&pk, &msg, &sig));
    assert_eq!(key.sign(&msg), sig, "deterministic");
    let mut other = msg;
    other[31] ^= 1;
    assert!(!verify(&pk, &other, &sig));
    let other_key = lean_sphincs::sign::Key::new([8; 32], [9; 16]);
    assert!(!verify(&other_key.public(), &msg, &sig));
}
