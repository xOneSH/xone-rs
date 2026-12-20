//! Lab only (`labs/pq`, not shipped): the BSC BEP-736 lab precompiles `MLDSA44VERIFY` (0x101) and
//! `SLHDSASHA2128SVERIFY` (0x102) (`labs/pq/src/precompile.rs`, included by path) on malformed
//! `pk ++ msg ++ sig` input. data[0] picks the row; data[1..3] is a u16 selector: bit 0 set cuts
//! or zero-pads the input to `sel >> 1` bytes, bit 0 clear keeps the exact length so the verifier
//! itself runs; the rest is (u16 offset, xor byte) triples. The result must be a 0 or 1 word and
//! agree with an independent implementation (`fips204` for ML-DSA-44, RustCrypto `slh-dsa` for
//! SLH-DSA-SHA2-128s). Only the exact input length can verify. No edits and no cut: must verify.
#![no_main]
#![allow(dead_code)]
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use libfuzzer_sys::fuzz_target;
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};
use std::sync::OnceLock;

#[path = "../../labs/pq/src/precompile.rs"]
mod precompile;
use precompile::{Bep736Pc, BEP736_MLDSA44, BEP736_MSG_LEN, BEP736_SLHDSA128S, ONE};

const MSG: [u8; BEP736_MSG_LEN] = [0x5c; BEP736_MSG_LEN];

fn valid44() -> &'static [u8] {
    static V: OnceLock<Vec<u8>> = OnceLock::new();
    V.get_or_init(|| {
        use fips204::ml_dsa_44 as f;
        let (pk, sk) = f::KG::keygen_from_seed(&[9; 32]);
        let sig = sk.try_sign_with_seed(&[0; 32], &MSG, &[]).unwrap();
        [&pk.into_bytes()[..], &MSG, &sig[..]].concat()
    })
}

fn valid_slh() -> &'static [u8] {
    static V: OnceLock<Vec<u8>> = OnceLock::new();
    V.get_or_init(|| {
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
        let sig = sk.try_sign_with_context(&MSG, &[], None).unwrap();
        [
            &AsRef::<VerifyingKey<Sha2_128s>>::as_ref(&sk).to_vec()[..],
            &MSG,
            &sig.to_vec()[..],
        ]
        .concat()
    })
}

type Row = (Bep736Pc, &'static [u8], fn(&[u8]) -> bool);

fn check44(input: &[u8]) -> bool {
    use fips204::ml_dsa_44 as f;
    let (pl, sl) = (f::PK_LEN, f::SIG_LEN);
    input.len() == pl + BEP736_MSG_LEN + sl && {
        let pk: [u8; f::PK_LEN] = input[..pl].try_into().unwrap();
        let sig: [u8; f::SIG_LEN] = input[pl + BEP736_MSG_LEN..].try_into().unwrap();
        f::PublicKey::try_from_bytes(pk)
            .is_ok_and(|pk| pk.verify(&input[pl..pl + BEP736_MSG_LEN], &sig, &[]))
    }
}

fn check_slh(input: &[u8]) -> bool {
    let pl = BEP736_SLHDSA128S.pk_len;
    input.len() == BEP736_SLHDSA128S.input_len()
        && VerifyingKey::<Sha2_128s>::try_from(&input[..pl]).is_ok_and(|vk| {
            Signature::<Sha2_128s>::try_from(&input[pl + BEP736_MSG_LEN..]).is_ok_and(|sig| {
                vk.try_verify_with_context(&input[pl..pl + BEP736_MSG_LEN], &[], &sig)
                    .is_ok()
            })
        })
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let (pc, valid, reference): Row = if sel & 1 == 0 {
        (BEP736_MLDSA44, valid44(), check44)
    } else {
        (BEP736_SLHDSA128S, valid_slh(), check_slh)
    };
    let mut input = valid.to_vec();
    let pristine = rest.is_empty();
    if let Some((cut, edits)) = rest.split_first_chunk::<2>() {
        let s = u16::from_le_bytes(*cut);
        if s & 1 == 1 {
            input.resize(usize::from(s >> 1) % (input.len() + 33), 0);
        }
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
    if input.len() != pc.input_len() {
        assert_eq!(out, [0; 32], "{} accepted a wrong length", pc.name);
    }
});
