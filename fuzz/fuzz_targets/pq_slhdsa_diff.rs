//! Lab only (`labs/pq`, not shipped): differential SLH-DSA-SHA2-128s verify, `fips205` (the lab
//! verifier behind reserved id 0x0004) against RustCrypto `slh-dsa`, on `pk ++ sig ++ msg`.
//! data[0] picks the context (empty or short); the rest is (u16 offset, xor byte) triples applied
//! to a valid input, then leftover bytes are appended to the message. Both must give the same
//! answer, also on the half-length truncation.
#![no_main]
use fips205::slh_dsa_sha2_128s as f;
use fips205::traits::{SerDes as _, Verifier as _};
use libfuzzer_sys::fuzz_target;
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};
use std::sync::OnceLock;

const MSG: &[u8] = b"xone pq fuzz";
const CTX: [&[u8]; 2] = [b"", b"xone"];

fn valid(c: usize) -> &'static [u8] {
    static V: [OnceLock<Vec<u8>>; 2] = [OnceLock::new(), OnceLock::new()];
    V[c].get_or_init(|| {
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
        let sig = sk.try_sign_with_context(MSG, CTX[c], None).unwrap();
        [
            &AsRef::<VerifyingKey<Sha2_128s>>::as_ref(&sk).to_vec()[..],
            &sig.to_vec()[..],
            MSG,
        ]
        .concat()
    })
}

fn ours(input: &[u8], ctx: &[u8]) -> bool {
    let (pl, sl) = (f::PK_LEN, f::SIG_LEN);
    input.len() >= pl + sl && {
        let pk: [u8; f::PK_LEN] = input[..pl].try_into().unwrap();
        let sig: [u8; f::SIG_LEN] = input[pl..pl + sl].try_into().unwrap();
        f::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(&input[pl + sl..], &sig, ctx))
    }
}

fn theirs(input: &[u8], ctx: &[u8]) -> bool {
    let (pl, sl) = (f::PK_LEN, f::SIG_LEN);
    if input.len() < pl + sl {
        return false;
    }
    let Ok(vk) = VerifyingKey::<Sha2_128s>::try_from(&input[..pl]) else {
        return false;
    };
    let Ok(sig) = Signature::<Sha2_128s>::try_from(&input[pl..pl + sl]) else {
        return false;
    };
    vk.try_verify_with_context(&input[pl + sl..], ctx, &sig)
        .is_ok()
}

fn check(input: &[u8], ctx: &[u8]) {
    assert_eq!(
        ours(input, ctx),
        theirs(input, ctx),
        "fips205 and slh-dsa disagree"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let c = usize::from(sel & 1);
    let mut input = valid(c).to_vec();
    let (edits, tail) = rest.as_chunks::<3>();
    for e in edits {
        let at = usize::from(u16::from_le_bytes([e[0], e[1]])) % input.len();
        input[at] ^= e[2];
    }
    input.extend_from_slice(tail);
    check(&input, CTX[c]);
    check(&input, CTX[1 - c]);
    check(&input[..input.len() / 2], CTX[c]);
});
