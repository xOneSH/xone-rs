//! G1: run the shared PQ vector file `spec/pq/vectors/ml-dsa-sigver-acvp.json`
//! against the ML-DSA libraries this workspace pins (`fips204`, and `ml-dsa` for the pure class).
//! Every vector's accept/reject result must equal NIST's. A skipped vector is never a pass: skips
//! are counted, printed, and must equal `EXPECTED_SKIPS`.

use fips204::traits::{SerDes, Verifier as _};
use fips204::{ml_dsa_44, ml_dsa_65, pre_hash};
use ml_dsa::{EncodedSignature, MlDsa44, MlDsa65, MlDsaParams};
use serde_json::Value;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use sha3::{
    digest::ExtendableOutput, digest::Update, digest::XofReader, Sha3_224, Sha3_256, Sha3_384,
    Sha3_512, Shake128, Shake256,
};

/// Classes the library API cannot express. None today. internal and mu go through ml-dsa only (fips204 hides them behind a feature).
const EXPECTED_SKIPS: usize = 0;
/// The pinned sample: (vectors, accepts, rejects). Change these only with an intended corpus change.
const EXPECTED: (usize, usize, usize) = (80, 24, 56);

fn hx(v: &Value, k: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(v[k].as_str().unwrap_or_else(|| panic!("missing {k}")))
        .expect("hex")
}

fn digest(alg: &str, m: &[u8]) -> (Vec<u8>, &'static [u8]) {
    fn shake<X: ExtendableOutput + Default + Update>(m: &[u8], n: usize) -> Vec<u8> {
        let mut x = X::default();
        x.update(m);
        let mut o = vec![0u8; n];
        x.finalize_xof().read(&mut o);
        o
    }
    match alg {
        "SHA2-224" => (Sha224::digest(m).to_vec(), &pre_hash::SHA2_224),
        "SHA2-256" => (Sha256::digest(m).to_vec(), &pre_hash::SHA2_256),
        "SHA2-384" => (Sha384::digest(m).to_vec(), &pre_hash::SHA2_384),
        "SHA2-512" => (Sha512::digest(m).to_vec(), &pre_hash::SHA2_512),
        "SHA2-512/224" => (Sha512_224::digest(m).to_vec(), &pre_hash::SHA2_512_224),
        "SHA2-512/256" => (Sha512_256::digest(m).to_vec(), &pre_hash::SHA2_512_256),
        "SHA3-224" => (Sha3_224::digest(m).to_vec(), &pre_hash::SHA3_224),
        "SHA3-256" => (Sha3_256::digest(m).to_vec(), &pre_hash::SHA3_256),
        "SHA3-384" => (Sha3_384::digest(m).to_vec(), &pre_hash::SHA3_384),
        "SHA3-512" => (Sha3_512::digest(m).to_vec(), &pre_hash::SHA3_512),
        "SHAKE-128" => (shake::<Shake128>(m, 32), &pre_hash::SHAKE_128),
        "SHAKE-256" => (shake::<Shake256>(m, 64), &pre_hash::SHAKE_256),
        _ => panic!("unknown hash {alg}"),
    }
}

/// ml-dsa crate, pure class only (second, independent verifier).
fn ml_pure<P: MlDsaParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = pk.try_into() else { return false };
    let vk = ml_dsa::VerifyingKey::<P>::decode(pk);
    let Ok(sig) = EncodedSignature::<P>::try_from(sig) else {
        return false;
    };
    ml_dsa::Signature::<P>::decode(&sig).is_some_and(|s| vk.verify_with_context(msg, ctx, &s))
}

/// ml-dsa crate, FIPS 204 Algorithm 8 (message M' given) or the externalMu form (mu given).
fn ml_internal<P: MlDsaParams>(v: &Value) -> bool {
    let (pk, sig) = (hx(v, "pk"), hx(v, "sig"));
    let Ok(pk) = pk.as_slice().try_into() else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(pk);
    let Ok(sig) = EncodedSignature::<P>::try_from(sig.as_slice()) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<P>::decode(&sig) else {
        return false;
    };
    if v["class"] == "acvp-external-mu" {
        let mu: [u8; 64] = hx(v, "mu").try_into().expect("mu is 64 bytes");
        vk.verify_mu(&mu.into(), &sig)
    } else {
        vk.verify_internal(&hx(v, "msg"), &sig)
    }
}

macro_rules! fips {
    ($m:ident, $P:ty, $v:expr) => {{
        use $m as f;
        let v: &Value = $v;
        let (pk, sig) = (hx(v, "pk"), hx(v, "sig"));
        let pk = <[u8; f::PK_LEN]>::try_from(pk.as_slice())
            .ok()
            .map(|b| f::PublicKey::try_from_bytes(b));
        let sig = <[u8; f::SIG_LEN]>::try_from(sig.as_slice()).ok();
        let cls = v["class"].as_str().unwrap();
        if cls == "acvp-internal" || cls == "acvp-external-mu" {
            return Some(ml_internal::<$P>(v));
        }
        let (Some(Ok(pk)), Some(sig)) = (pk, sig) else {
            return Some(false);
        };
        match cls {
            "acvp-pure" => {
                let (m, c) = (hx(v, "msg"), hx(v, "ctx"));
                let a = pk.verify(&m, &sig, &c);
                let b = ml_pure::<$P>(&hx(v, "pk"), &m, &c, &hx(v, "sig"));
                assert_eq!(a, b, "two verifiers disagree on {}", v["id"]);
                Some(a)
            }
            "acvp-prehash" => {
                let (d, oid) = digest(v["hash_alg"].as_str().unwrap(), &hx(v, "msg"));
                Some(pk.hash_verify(&d, &sig, &hx(v, "ctx"), oid))
            }
            _ => None,
        }
    }};
}

fn run(v: &Value) -> Option<bool> {
    match v["alg"].as_str().unwrap() {
        "ML-DSA-44" => fips!(ml_dsa_44, MlDsa44, v),
        "ML-DSA-65" => fips!(ml_dsa_65, MlDsa65, v),
        a => panic!("unknown alg {a}"),
    }
}

#[test]
fn ml_dsa_sigver_acvp_vectors_match_nist() {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(|| {
            let p = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../spec/pq/vectors/ml-dsa-sigver-acvp.json"
            );
            let doc: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
            assert_eq!(doc["format"], "xone-pq-vectors/1");
            let (mut pass, mut fail, mut skip, mut acc, mut rej) = (0, 0, 0, 0, 0);
            let mut ids = std::collections::HashSet::new();
            for v in doc["vectors"].as_array().unwrap() {
                assert!(
                    ids.insert(v["id"].as_str().expect("id")),
                    "duplicate id {}",
                    v["id"]
                );
                let want = match v["expect"].as_str() {
                    Some("accept") => true,
                    Some("reject") => false,
                    e => panic!("{}: verdict must be accept or reject, got {e:?}", v["id"]),
                };
                if want {
                    acc += 1
                } else {
                    rej += 1
                }
                match run(v) {
                    None => {
                        skip += 1;
                        println!("SKIP {}", v["id"])
                    }
                    Some(got) if got == want => pass += 1,
                    Some(got) => {
                        fail += 1;
                        println!("DISAGREE {} nist={want} lib={got}", v["id"])
                    }
                }
            }
            println!("vectors: accept={acc} reject={rej} pass={pass} fail={fail} skip={skip}");
            assert_eq!(fail, 0, "library disagrees with NIST");
            assert_eq!(
                skip, EXPECTED_SKIPS,
                "unexpected skips (a skip is not a pass)"
            );
            assert_eq!(pass + skip + fail, acc + rej);
            assert_eq!(
                (acc + rej, acc, rej),
                EXPECTED,
                "corpus is not the pinned sample (an empty corpus is not a pass)"
            );
        })
        .unwrap()
        .join()
        .unwrap();
}
