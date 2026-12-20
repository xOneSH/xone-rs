//! Lab only (`labs/pq`, not shipped): the real EIP-8355 `VERIFY_MLDSA44/65/87` precompile code
//! (`labs/pq/src/precompile.rs`, included by path) on malformed `pk ++ sig ++ msg` input, against
//! `fips204`. data[0] picks the set; data[1..3] is a length selector (the input is cut at, or
//! zero-padded to, that length); the rest is (u16 offset, xor byte) triples. Any length and any
//! content must give a 32-byte word that is 0 or 1, the same answer as `fips204`, and a gas
//! charge that follows `BASE + 6 * ceil(msg_len / 32)`. No edits and no cut: must verify.
#![no_main]
#![allow(dead_code)]
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

#[path = "../../labs/pq/src/precompile.rs"]
mod precompile;
use precompile::{MlDsaPc, MLDSA44, MLDSA65, MLDSA87, ONE};

const MSG: &[u8] = b"xone pq fuzz";

macro_rules! set {
    ($valid:ident, $check:ident, $m:ident) => {
        fn $valid() -> &'static [u8] {
            static V: OnceLock<Vec<u8>> = OnceLock::new();
            V.get_or_init(|| {
                use fips204::$m as f;
                let (pk, sk) = f::KG::keygen_from_seed(&[9; 32]);
                let sig = sk.try_sign_with_seed(&[0; 32], MSG, &[]).unwrap();
                [&pk.into_bytes()[..], &sig[..], MSG].concat()
            })
        }
        fn $check(input: &[u8]) -> bool {
            use fips204::$m as f;
            let (pl, sl) = (f::PK_LEN, f::SIG_LEN);
            input.len() >= pl + sl && {
                let pk: [u8; f::PK_LEN] = input[..pl].try_into().unwrap();
                let sig: [u8; f::SIG_LEN] = input[pl..pl + sl].try_into().unwrap();
                f::PublicKey::try_from_bytes(pk)
                    .is_ok_and(|pk| pk.verify(&input[pl + sl..], &sig, &[]))
            }
        }
    };
}
set!(valid44, check44, ml_dsa_44);
set!(valid65, check65, ml_dsa_65);
set!(valid87, check87, ml_dsa_87);

type Set = (MlDsaPc, fn() -> &'static [u8], fn(&[u8]) -> bool);

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let (pc, valid, reference): Set = match sel % 3 {
        0 => (MLDSA44, valid44, check44),
        1 => (MLDSA65, valid65, check65),
        _ => (MLDSA87, valid87, check87),
    };
    let mut input = valid().to_vec();
    let pristine = rest.is_empty();
    if let Some((cut, edits)) = rest.split_first_chunk::<2>() {
        let len = usize::from(u16::from_le_bytes(*cut)) % (input.len() + 33);
        input.resize(len, 0);
        for e in edits.as_chunks::<3>().0 {
            if input.is_empty() {
                break;
            }
            let at = usize::from(u16::from_le_bytes([e[0], e[1]])) % input.len();
            input[at] ^= e[2];
        }
    }
    let out = pc.run(&input);
    assert!(out == ONE || out == [0; 32], "output is not a boolean word");
    assert_eq!(out == ONE, reference(&input), "{} disagrees", pc.name);
    if pristine {
        assert_eq!(out, ONE, "valid input rejected");
    }
    let msg_len = input.len().saturating_sub(pc.pk_len + pc.sig_len);
    assert_eq!(
        pc.gas(input.len()),
        pc.base_gas + 6 * msg_len.div_ceil(32) as u64
    );
});
