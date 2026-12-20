//! Lab only (`labs/pq`, not shipped): differential ML-DSA-44/65/87 verify, `ml-dsa` (the lab
//! precompile backend) against `fips204`, on precompile-shaped input `pk ++ sig ++ msg`.
//! data[0] picks the set; the rest is (u16 offset, xor byte) triples applied to a valid input,
//! then any leftover bytes are appended to the message. Both crates must give the same answer.
#![no_main]
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use libfuzzer_sys::fuzz_target;
use ml_dsa::{EncodedSignature, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use std::sync::OnceLock;

const MSG: &[u8] = b"xone pq fuzz";

fn ml<P: MlDsaParams>(input: &[u8], pk_len: usize, sig_len: usize) -> bool {
    if input.len() < pk_len + sig_len {
        return false;
    }
    let (pk, rest) = input.split_at(pk_len);
    let (sig, msg) = rest.split_at(sig_len);
    let vk = ml_dsa::VerifyingKey::<P>::decode(pk.try_into().unwrap());
    let Ok(sig) = EncodedSignature::<P>::try_from(sig) else {
        return false;
    };
    ml_dsa::Signature::<P>::decode(&sig).is_some_and(|s| vk.verify_with_context(msg, &[], &s))
}

macro_rules! set {
    ($valid:ident, $check:ident, $P:ty, $m:ident) => {
        fn $valid() -> &'static [u8] {
            static V: OnceLock<Vec<u8>> = OnceLock::new();
            V.get_or_init(|| {
                use fips204::$m as f;
                let (pk, sk) = f::KG::keygen_from_seed(&[7; 32]);
                let sig = sk.try_sign_with_seed(&[0; 32], MSG, &[]).unwrap();
                [&pk.into_bytes()[..], &sig[..], MSG].concat()
            })
        }
        fn $check(input: &[u8]) {
            use fips204::$m as f;
            let (pl, sl) = (f::PK_LEN, f::SIG_LEN);
            let theirs = input.len() >= pl + sl && {
                let pk: [u8; f::PK_LEN] = input[..pl].try_into().unwrap();
                let sig: [u8; f::SIG_LEN] = input[pl..pl + sl].try_into().unwrap();
                f::PublicKey::try_from_bytes(pk)
                    .is_ok_and(|pk| pk.verify(&input[pl + sl..], &sig, &[]))
            };
            assert_eq!(
                ml::<$P>(input, pl, sl),
                theirs,
                "{} disagree",
                stringify!($m)
            );
        }
    };
}
set!(valid44, check44, MlDsa44, ml_dsa_44);
set!(valid65, check65, MlDsa65, ml_dsa_65);
set!(valid87, check87, MlDsa87, ml_dsa_87);

type Engine = (fn() -> &'static [u8], fn(&[u8]));

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let (valid, check): Engine = match sel % 3 {
        0 => (valid44, check44),
        1 => (valid65, check65),
        _ => (valid87, check87),
    };
    let mut input = valid().to_vec();
    let (edits, tail) = rest.as_chunks::<3>();
    for e in edits {
        let at = u16::from_le_bytes([e[0], e[1]]) as usize % input.len();
        input[at] ^= e[2];
    }
    input.extend_from_slice(tail);
    check(&input);
    // Truncated input: the parser must reject it in both crates the same way.
    check(&input[..input.len() / 2]);
});
