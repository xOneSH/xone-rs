//! Cross-implementation check for ML-DSA-44/65/87: `ml-dsa` (the lab precompile backend) against
//! `fips204`. Same seed gives the same public key; deterministic signatures match byte for byte;
//! each crate verifies the other's signature and both reject a one-bit flip. Then every committed
//! Wycheproof verify row (`testdata/mldsa_wycheproof.tsv`) gets the same 1/0 from `fips204` as the
//! file states, so the vectors are checked against two implementations, not one.

use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use ml_dsa::{EncodedSignature, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey};

fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s).expect("hex")
}

/// The `ml-dsa` side: (pk, deterministic signature), and verify of a foreign signature.
fn ml<P: MlDsaParams>(seed: [u8; 32], msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let sk = SigningKey::<P>::from_seed(&seed.into());
    let pk = sk.verifying_key().encode().to_vec();
    let sig = sk.expanded_key().sign_deterministic(msg, &[]).unwrap();
    (pk, sig.encode().to_vec())
}

fn ml_verify<P: MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let vk = ml_dsa::VerifyingKey::<P>::decode(pk.try_into().unwrap());
    let Ok(sig) = EncodedSignature::<P>::try_from(sig) else {
        return false;
    };
    ml_dsa::Signature::<P>::decode(&sig).is_some_and(|s| vk.verify_with_context(msg, &[], &s))
}

macro_rules! cross {
    ($name:ident, $P:ty, $m:ident) => {
        fn $name() {
            use fips204::$m as f;
            let msg = b"xone pq lab cross-test";
            for seed in [[0u8; 32], [0x5a; 32], core::array::from_fn(|i| i as u8)] {
                let (ml_pk, ml_sig) = ml::<$P>(seed, msg);
                let (pk, sk) = f::KG::keygen_from_seed(&seed);
                // FIPS 204 deterministic variant: rnd = 32 zero bytes.
                let sig = sk.try_sign_with_seed(&[0; 32], msg, &[]).unwrap();
                assert_eq!(
                    pk.clone().into_bytes().as_slice(),
                    ml_pk,
                    "{} pk",
                    stringify!($m)
                );
                assert_eq!(sig.as_slice(), ml_sig, "{} sig", stringify!($m));

                // ml-dsa signature -> fips204 verify, and the reverse.
                let ml_sig_arr: [u8; f::SIG_LEN] = ml_sig.clone().try_into().unwrap();
                assert!(
                    pk.verify(msg, &ml_sig_arr, &[]),
                    "{} fips204<-ml-dsa",
                    stringify!($m)
                );
                assert!(
                    ml_verify::<$P>(&ml_pk, msg, &sig),
                    "{} ml-dsa<-fips204",
                    stringify!($m)
                );

                let mut bad = sig;
                bad[7] ^= 1;
                assert!(!pk.verify(msg, &bad, &[]));
                assert!(!ml_verify::<$P>(&ml_pk, msg, &bad));
            }
        }
    };
}
cross!(cross44, MlDsa44, ml_dsa_44);
cross!(cross65, MlDsa65, ml_dsa_65);
cross!(cross87, MlDsa87, ml_dsa_87);

fn fips204_verify(set: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    macro_rules! v {
        ($m:ident) => {{
            use fips204::$m as f;
            let (Ok(pk), Ok(sig)) = (
                <[u8; f::PK_LEN]>::try_from(pk),
                <[u8; f::SIG_LEN]>::try_from(sig),
            ) else {
                return false;
            };
            f::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(msg, &sig, &[]))
        }};
    }
    match set {
        "44" => v!(ml_dsa_44),
        "65" => v!(ml_dsa_65),
        "87" => v!(ml_dsa_87),
        other => panic!("unknown set {other}"),
    }
}

/// ML-DSA needs a large stack in debug builds (the precompile tests do the same).
fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn mldsa_ml_dsa_vs_fips204_sign_verify() {
    big_stack(|| {
        cross44();
        cross65();
        cross87();
    });
}

#[test]
fn mldsa_wycheproof_vectors_fips204() {
    big_stack(|| {
        let text = include_str!("../testdata/mldsa_wycheproof.tsv");
        let (mut n, mut valid) = (0, 0);
        for l in text.lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = l.split('\t').collect();
            let want = f[5] == "valid";
            let got = fips204_verify(f[0], &hex(f[2]), &hex(f[3]), &hex(f[4]));
            assert_eq!(got, want, "fips204 ML-DSA-{} tcId {}", f[0], f[1]);
            n += 1;
            valid += want as usize;
        }
        assert!(n >= 30 && valid >= 3, "{n} cases, {valid} valid");
    });
}
