//! Wycheproof ML-DSA sign vectors (`testdata/wycheproof-sign/mldsa_sign.tsv`, Apache-2.0) against both
//! lab libraries. `seed` rows: the key comes from a 32-byte seed; `ml-dsa` and `fips204` must derive the
//! stated public key and produce the stated signature (deterministic, or hedged with the stated rnd).
//! `noseed` rows: the key is an expanded private key; `fips204` signs with it. Invalid rows (context longer than 255 bytes,
//! wrong key length, malformed key) must be refused. Every produced signature also verifies in both crates.
//! All rows: `python3 subset.py <dir> --all > all.tsv`, then PQ_LAB_WYCHEPROOF_SIGN_TSV=all.tsv.

use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use ml_dsa::{EncodedSignature, Keypair as _, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey};

fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s).expect("hex")
}

fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

struct Row {
    set: String,
    seed_mode: bool,
    tc: String,
    key: Vec<u8>,
    pk: Vec<u8>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    rnd: Vec<u8>,
    sig: Vec<u8>,
    valid: bool,
}

fn rows() -> Vec<Row> {
    let text = std::env::var("PQ_LAB_WYCHEPROOF_SIGN_TSV")
        .ok()
        .map(|p| std::fs::read_to_string(p).expect("read"))
        .unwrap_or_else(|| include_str!("../testdata/wycheproof-sign/mldsa_sign.tsv").to_string());
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Row {
                set: f[0].into(),
                seed_mode: f[1] == "seed",
                tc: format!("{}-{}-{}", f[0], f[1], f[2]),
                key: hex(f[4]),
                pk: hex(f[5]),
                msg: hex(f[6]),
                ctx: hex(f[7]),
                rnd: hex(f[8]),
                sig: hex(f[9]),
                valid: f[10] == "valid",
            }
        })
        .collect()
}

/// `ml-dsa`: from the seed, sign with the stated rnd (zeros when absent). `None` when it refuses.
fn ml_sign<P: MlDsaParams>(r: &Row) -> Option<(Vec<u8>, Vec<u8>)> {
    let seed: [u8; 32] = r.key.as_slice().try_into().ok()?;
    let sk = SigningKey::<P>::from_seed(&seed.into());
    let pk = sk.verifying_key().encode().to_vec();
    if r.ctx.len() > 255 {
        return None;
    }
    let rnd: [u8; 32] = if r.rnd.is_empty() {
        [0; 32]
    } else {
        r.rnd.as_slice().try_into().unwrap()
    };
    let ctx_len = [r.ctx.len() as u8];
    let sig = sk
        .expanded_key()
        .sign_internal(&[&[0], &ctx_len, &r.ctx, &r.msg], &rnd.into());
    Some((pk, sig.encode().to_vec()))
}

fn ml_verify<P: MlDsaParams>(pk: &[u8], r: &Row, sig: &[u8]) -> bool {
    let vk = ml_dsa::VerifyingKey::<P>::decode(pk.try_into().unwrap());
    let Ok(sig) = EncodedSignature::<P>::try_from(sig) else {
        return false;
    };
    ml_dsa::Signature::<P>::decode(&sig).is_some_and(|s| vk.verify_with_context(&r.msg, &r.ctx, &s))
}

macro_rules! run_set {
    ($rows:expr, $set:literal, $P:ty, $m:ident) => {{
        use fips204::$m as f;
        let mut n = 0;
        for r in $rows.iter().filter(|r| r.set == $set) {
            let rnd: [u8; 32] = if r.rnd.is_empty() {
                [0; 32]
            } else {
                r.rnd.as_slice().try_into().unwrap()
            };
            // fips204: key (seed or expanded), sign.
            let fips = if r.seed_mode {
                <[u8; 32]>::try_from(r.key.as_slice())
                    .ok()
                    .map(|s| f::KG::keygen_from_seed(&s))
                    .and_then(|(pk, sk)| {
                        sk.try_sign_with_seed(&rnd, &r.msg, &r.ctx)
                            .ok()
                            .map(|s| (pk, s))
                    })
            } else {
                <[u8; f::SK_LEN]>::try_from(r.key.as_slice())
                    .ok()
                    .and_then(|k| f::PrivateKey::try_from_bytes(k).ok())
                    .and_then(|sk| {
                        let pk =
                            f::PublicKey::try_from_bytes(r.pk.as_slice().try_into().ok()?).ok()?;
                        sk.try_sign_with_seed(&rnd, &r.msg, &r.ctx)
                            .ok()
                            .map(|s| (pk, s))
                    })
            };
            if !r.valid {
                assert!(fips.is_none(), "fips204 accepted invalid case {}", r.tc);
                if r.seed_mode {
                    assert!(
                        ml_sign::<$P>(r).is_none(),
                        "ml-dsa accepted invalid case {}",
                        r.tc
                    );
                }
                n += 1;
                continue;
            }
            let (pk, sig) = fips.unwrap_or_else(|| panic!("fips204 refused valid case {}", r.tc));
            assert_eq!(
                sig.as_slice(),
                r.sig.as_slice(),
                "fips204 signature, {}",
                r.tc
            );
            assert_eq!(
                pk.clone().into_bytes().as_slice(),
                r.pk.as_slice(),
                "fips204 pk, {}",
                r.tc
            );
            assert!(pk.verify(&r.msg, &sig, &r.ctx), "fips204 verify, {}", r.tc);
            assert!(
                ml_verify::<$P>(&r.pk, r, &sig),
                "ml-dsa verify of fips204 signature, {}",
                r.tc
            );
            if r.seed_mode {
                let (mpk, msig) =
                    ml_sign::<$P>(r).unwrap_or_else(|| panic!("ml-dsa refused {}", r.tc));
                assert_eq!(mpk, r.pk, "ml-dsa pk, {}", r.tc);
                assert_eq!(msig, r.sig, "ml-dsa signature, {}", r.tc);
            }
            n += 1;
        }
        n
    }};
}

#[test]
fn wycheproof_sign_vectors_ml_dsa_and_fips204() {
    big_stack(|| {
        let rows = rows();
        let total = run_set!(rows, "44", MlDsa44, ml_dsa_44)
            + run_set!(rows, "65", MlDsa65, ml_dsa_65)
            + run_set!(rows, "87", MlDsa87, ml_dsa_87);
        assert_eq!(total, rows.len());
        assert!(rows.len() >= 30, "{} rows", rows.len());
    });
}
