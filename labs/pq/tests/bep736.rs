//! BSC BEP-736 lab precompiles (`src/precompile.rs`, `BEP736_*`) against the EIP-8355 lab rows.
//!
//! BEP-736 (bnb-chain/BEPs `BEP-736.md` at `22dab0ff`) verifies a fixed 32-byte message with the
//! input order `pk ++ msg ++ sig`; EIP-8355 takes `pk ++ sig ++ msg` with any message length. The
//! same ML-DSA-44 signature over a 32-byte digest must give the same answer through both layouts.
//! The SLH-DSA-SHA2-128s row runs the two 32-byte-message Bor vectors (circl, OpenSSL) re-ordered
//! into the BEP-736 layout.

#[allow(dead_code)]
#[path = "../src/precompile.rs"]
mod precompile;

use fips204::ml_dsa_44 as f44;
use fips204::traits::{SerDes as _, Signer as _};
use precompile::{
    BEP736_MLDSA44, BEP736_MSG_LEN, BEP736_SLHDSA128S, BEP743_MLDSA65, BEP743_SLHDSA128S, MLDSA44,
    MLDSA65, ONE,
};

fn bep736(pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
    [pk, msg, sig].concat()
}

#[test]
fn sizes_addresses_and_gas_are_the_spec_values() {
    assert_eq!(BEP736_MLDSA44.input_len(), 3_764, "BEP-736 section 4.2");
    assert_eq!(BEP736_SLHDSA128S.input_len(), 7_920, "BEP-736 section 4.2");
    assert_eq!(
        (BEP736_MLDSA44.address, BEP736_SLHDSA128S.address),
        (0x101, 0x102)
    );
    assert_eq!(
        (BEP736_MLDSA44.gas, BEP736_SLHDSA128S.gas),
        (10_000, 60_000)
    );
    // EIP-8355 ML-DSA-44 for the same 32-byte message: 6,500 + 6 * 1.
    assert_eq!(MLDSA44.gas(1312 + 2420 + 32), 6_506);
}

/// Signed with `fips204` (not the `ml-dsa` crate the precompiles use), so this is also a
/// cross-crate check.
#[test]
fn mldsa44_same_answer_through_bep736_and_eip8355() {
    let (pk, sk) = f44::try_keygen().unwrap();
    let pk = pk.into_bytes();
    let msg = [0x5c; BEP736_MSG_LEN];
    let sig = sk.try_sign(&msg, &[]).unwrap();
    let ok = BEP736_MLDSA44.run(&bep736(&pk, &msg, &sig));
    assert_eq!(ok, ONE);
    assert_eq!(MLDSA44.run(&[&pk[..], &sig[..], &msg[..]].concat()), ONE);
    // Wrong length (31- or 33-byte message), trailing byte, flipped bits: 0, never a revert.
    let mut bad_msg = msg;
    bad_msg[0] ^= 1;
    let mut bad_sig = sig;
    bad_sig[100] ^= 1;
    for input in [
        bep736(&pk, &msg[..31], &sig),
        bep736(&pk, &[&msg[..], &[0][..]].concat(), &sig),
        [bep736(&pk, &msg, &sig), vec![0]].concat(),
        bep736(&pk, &bad_msg, &sig),
        bep736(&pk, &msg, &bad_sig),
        vec![],
    ] {
        assert_eq!(BEP736_MLDSA44.run(&input), [0; 32]);
    }
    // A signature made with a non-empty context fails under the pure, empty-context rule.
    let ctx_sig = sk.try_sign(&msg, b"xone").unwrap();
    assert_eq!(BEP736_MLDSA44.run(&bep736(&pk, &msg, &ctx_sig)), [0; 32]);
}

fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s.trim()).expect("hex")
}

#[test]
fn slh_dsa_sha2_128s_bor_vectors_in_bep736_layout() {
    let rows: Vec<_> = include_str!("../testdata/bor-2516/slhdsa-sha2-128s.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|c| hex(c[2]).len() == 32 + 7856 + 32)
        .collect();
    assert_eq!(rows.len(), 2, "circl and OpenSSL 32-byte rows");
    for c in rows {
        let input = hex(c[2]);
        let (pk, rest) = input.split_at(32);
        let (sig, msg) = rest.split_at(7856);
        let want = if c[1] == "1" { ONE } else { [0; 32] };
        assert_eq!(
            BEP736_SLHDSA128S.run(&bep736(pk, msg, sig)),
            want,
            "{}",
            c[0]
        );
        let mut bad = bep736(pk, msg, sig);
        bad[40] ^= 1; // message byte
        assert_eq!(BEP736_SLHDSA128S.run(&bad), [0; 32], "{} tampered", c[0]);
        // The EIP-8355/EIP-8800 order is not accepted at the BEP-736 address.
        assert_eq!(
            BEP736_SLHDSA128S.run(&input),
            [0; 32],
            "{} wrong order",
            c[0]
        );
    }
}

/// BEP-736 for Hooke (bnb-chain/BEPs#743 `d8c0b847`, bnb-chain/bsc#3927 `4d45611b`; both open, so
/// UNVERIFIED-upstream): section 4.1 addresses, section 4.2 input sizes, section 4.4 fixed gas.
#[test]
fn hooke_rows_are_the_bep743_values() {
    assert_eq!(
        (BEP743_MLDSA65.address, BEP743_SLHDSA128S.address),
        (0x71, 0x72)
    );
    assert_eq!(
        (BEP743_MLDSA65.input_len(), BEP743_SLHDSA128S.input_len()),
        (5_293, 7_920)
    );
    assert_eq!((BEP743_MLDSA65.gas, BEP743_SLHDSA128S.gas), (9_000, 30_000));
    assert_eq!(
        (BEP743_MLDSA65.name, BEP743_SLHDSA128S.name),
        ("MLDSA65VERIFY", "SLHDSASHA2128SVERIFY")
    );
    // the 22dab0ff rows are kept as they were
    assert_eq!(
        (BEP736_MLDSA44.address, BEP736_MLDSA44.gas),
        (0x101, 10_000)
    );
    assert_eq!(
        (BEP736_SLHDSA128S.address, BEP736_SLHDSA128S.gas),
        (0x102, 60_000)
    );
}

/// ML-DSA-65 at 0x71: signed with `fips204` (not the `ml-dsa` crate the rows use), the same answer as
/// the EIP-8355 `VERIFY_MLDSA65` row; wrong lengths, tampering, a context signature and an ML-DSA-44
/// input give 0, never a revert.
#[test]
fn mldsa65_hooke_row_matches_eip8355_and_refuses_the_rest() {
    use fips204::ml_dsa_65 as f65;
    let (pk, sk) = f65::try_keygen().unwrap();
    let pk = pk.into_bytes();
    let msg = [0x6d; BEP736_MSG_LEN];
    let sig = sk.try_sign(&msg, &[]).unwrap();
    assert_eq!(BEP743_MLDSA65.run(&bep736(&pk, &msg, &sig)), ONE);
    assert_eq!(MLDSA65.run(&[&pk[..], &sig[..], &msg[..]].concat()), ONE);
    let mut bad_msg = msg;
    bad_msg[31] ^= 1;
    let mut bad_sig = sig;
    bad_sig[3_000] ^= 1;
    let mut bad_pk = pk;
    bad_pk[7] ^= 1;
    let ctx_sig = sk.try_sign(&msg, b"bsc").unwrap();
    for input in [
        bep736(&pk, &msg[..31], &sig),
        [bep736(&pk, &msg, &sig), vec![0]].concat(),
        bep736(&pk, &bad_msg, &sig),
        bep736(&pk, &msg, &bad_sig),
        bep736(&bad_pk, &msg, &sig),
        bep736(&pk, &msg, &ctx_sig),
        [&pk[..], &sig[..], &msg[..]].concat(),
        vec![],
    ] {
        assert_eq!(BEP743_MLDSA65.run(&input), [0; 32]);
    }
    let (pk44, sk44) = f44::try_keygen().unwrap();
    let sig44 = sk44.try_sign(&msg, &[]).unwrap();
    assert_eq!(
        BEP743_MLDSA65.run(&bep736(&pk44.into_bytes(), &msg, &sig44)),
        [0; 32]
    );
}

/// SLH-DSA-SHA2-128s at 0x72 gives the 0x102 answer on the two 32-byte Bor vectors: only the
/// address and the gas differ.
#[test]
fn slh_dsa_hooke_row_answers_as_the_22dab0ff_row() {
    let rows: Vec<_> = include_str!("../testdata/bor-2516/slhdsa-sha2-128s.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|c| hex(c[2]).len() == 32 + 7856 + 32)
        .collect();
    assert_eq!(rows.len(), 2);
    for c in rows {
        let input = hex(c[2]);
        let (pk, rest) = input.split_at(32);
        let (sig, msg) = rest.split_at(7856);
        let call = bep736(pk, msg, sig);
        assert_eq!(
            BEP743_SLHDSA128S.run(&call),
            BEP736_SLHDSA128S.run(&call),
            "{}",
            c[0]
        );
        let want = if c[1] == "1" { ONE } else { [0; 32] };
        assert_eq!(BEP743_SLHDSA128S.run(&call), want, "{}", c[0]);
        assert_eq!(BEP743_SLHDSA128S.run(&call[1..]), [0; 32]);
    }
}
