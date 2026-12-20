#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! Hybrid signature separability, lab record. A hybrid signature in the `crypto_hybrid` framing
//! (`docs/pq/hybrid.md`) is encoded, decoded, and one half is cut out. Each half is then offered
//! alone to every verifier context the repo models, and the outcome is asserted:
//!
//! | Half | Context | Outcome today |
//! | --- | --- | --- |
//! | PQ (ML-DSA-65) | any `ctx` (domain tag, other tag, empty), over the bare `msg` | refused |
//! | PQ | empty `ctx` over `M'` (`hybrid_message`) | accepted (it is a signature over `M'` only) |
//! | PQ | empty `ctx` over `M'` of another domain or id pair | refused |
//! | PQ | lab EIP-8355 precompile `VERIFY_MLDSA65`, `pk ++ sig ++ msg` | refused (output 0) |
//! | PQ | lab EIP-8355 precompile, `pk ++ sig ++ M'` | accepted (output 1) |
//! | classical (secp256k1) | `xone_primitives::ecrecover` (seal recovery helper) over `keccak256(msg)` | refused (recovers another address) |
//! | classical | revm `=43.0.3` ECRECOVER (0x01) over `keccak256(msg)` | refused (returns another address) |
//! | classical | `Secp256k1Verifier::recover` plus an address compare over `keccak256(msg)`, every `Domain` | refused |
//! | classical | the same three over `keccak256(M')` | accepted, recovers the signer (it is a signature over `M'` only) |
//! | classical | low-S rule of the typed-tx path | passes |
//!
//! Both halves sign `M'` (`docs/pq/hybrid.md`, separability rule): the PQ half with an empty
//! `ctx`, the classical half over `keccak256(M')`, so each is still one 32-byte Keccak-256
//! digest (decision A). No PQ id is active: `never_active` still refuses the whole hybrid
//! signature.

#[allow(dead_code)]
#[path = "../src/precompile.rs"]
mod precompile;

use alloy_primitives::{keccak256, Address, Bytes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use k256::ecdsa::SigningKey;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65 as MlDsa65Params};
use precompile::{MLDSA65, ONE};
use revm::precompile::secp256k1::ec_recover_run;
use xone_primitives::{
    ecrecover, hybrid_message, is_low_s, never_active, verify_hybrid, AlgorithmId, CryptoError,
    Domain, HybridKey, HybridSignature, PqVerifier, PublicKey, Secp256k1Verifier, Signature,
    Verifier as _,
};

const ML_DSA_65: u16 = 0x0002;

/// ML-DSA-65 through `fips204 =0.5.0` (lab input only), the verifier shape `verify_hybrid` calls.
struct Fips204MlDsa65;

impl PqVerifier for Fips204MlDsa65 {
    fn algorithm(&self) -> u16 {
        ML_DSA_65
    }
    fn verify(&self, ctx: &[u8], msg: &[u8], key: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let key: [u8; ml_dsa_65::PK_LEN] = key.try_into().map_err(|_| CryptoError::Mismatch)?;
        let sig: &[u8; ml_dsa_65::SIG_LEN] = sig.try_into().map_err(|_| CryptoError::Mismatch)?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(key).map_err(|_| CryptoError::Mismatch)?;
        pk.verify(msg, sig, ctx)
            .then_some(())
            .ok_or(CryptoError::Mismatch)
    }
}

/// The `ml-dsa =0.1.2` library the lab precompile uses, with a caller-chosen `ctx`. With an empty
/// `ctx` this is the precompile's own check; with a domain tag it is the control row.
fn ml_dsa_crate_verify(ctx: &[u8], msg: &[u8], pk: &[u8], sig: &[u8]) -> bool {
    let pk = EncodedVerifyingKey::<MlDsa65Params>::try_from(pk).unwrap();
    let sig = EncodedSignature::<MlDsa65Params>::try_from(sig).unwrap();
    let vk = ml_dsa::VerifyingKey::<MlDsa65Params>::decode(&pk);
    ml_dsa::Signature::<MlDsa65Params>::decode(&sig)
        .is_some_and(|s| vk.verify_with_context(msg, ctx, &s))
}

struct Signer {
    ec: SigningKey,
    pq: ml_dsa_65::PrivateKey,
    key: HybridKey,
}

fn signer() -> Signer {
    let ec = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let (pk, pq) = ml_dsa_65::KG::keygen_from_seed(&[0x22; 32]);
    let p = ec.verifying_key().to_encoded_point(false);
    let addr = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
    let key = HybridKey {
        classical: PublicKey {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: Bytes::copy_from_slice(addr.as_slice()),
        },
        pq_algorithm: ML_DSA_65,
        pq: pk.into_bytes().to_vec().into(),
    };
    Signer { ec, pq, key }
}

fn framed(domain: Domain, msg: &[u8]) -> Vec<u8> {
    hybrid_message(domain, AlgorithmId::Secp256k1Keccak.id(), ML_DSA_65, msg)
}

/// A hybrid signature as the framing defines it: secp256k1 over `keccak256(M')`, pure ML-DSA-65
/// over `M'` (`hybrid_message`) with an empty `ctx`. Returned as wire bytes.
fn sign_hybrid(s: &Signer, domain: Domain, msg: &[u8]) -> Vec<u8> {
    let digest = keccak256(framed(domain, msg));
    let (sig, rec) = s.ec.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut classical = sig.to_bytes().to_vec();
    classical.push(rec.to_byte());
    let pq =
        s.pq.try_sign_with_seed(&[0x33; 32], &framed(domain, msg), &[])
            .unwrap();
    HybridSignature {
        classical: Signature {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: classical.into(),
        },
        pq_algorithm: ML_DSA_65,
        pq: pq.to_vec().into(),
    }
    .encode()
    .unwrap()
}

fn lab_active(id: u16) -> bool {
    id == ML_DSA_65
}

fn msg_for(domain: Domain) -> Vec<u8> {
    ["separability/", domain.tag()].concat().into_bytes()
}

/// The fixture is a real hybrid signature: whole, it passes `verify_hybrid` under a lab rule and
/// is refused by `never_active`. Without this the rows below would test a made-up signature.
#[test]
fn the_fixture_is_a_valid_hybrid_signature_and_never_active_refuses_it() {
    let s = signer();
    for d in Domain::ALL.iter().copied() {
        let msg = msg_for(d);
        let sig = HybridSignature::decode(ML_DSA_65, &sign_hybrid(&s, d, &msg)).unwrap();
        let v = |active: &dyn Fn(u16) -> bool| {
            verify_hybrid(
                &Secp256k1Verifier,
                &Fips204MlDsa65,
                active,
                d,
                &msg,
                &s.key,
                &sig,
            )
        };
        assert_eq!(v(&lab_active), Ok(()), "{d:?}");
        assert_eq!(v(&never_active), Err(CryptoError::Reserved(ML_DSA_65)));
    }
}

/// The PQ half, cut out, in each modelled verifier context. Offered the bare `msg` (what a
/// tx or vote verifier checks), under any `ctx`, it is refused; only `M'` verifies.
#[test]
fn stripped_pq_half_in_each_verifier_context() {
    let s = signer();
    for d in Domain::ALL.iter().copied() {
        let msg = msg_for(d);
        let m2 = framed(d, &msg);
        let pq = HybridSignature::decode(ML_DSA_65, &sign_hybrid(&s, d, &msg))
            .unwrap()
            .pq;

        // Bare message, every ctx the repo models (own tag, any other tag, empty): refused in
        // both lab libraries. Without the framing the own-tag row was accepted.
        for ctx in Domain::ALL
            .iter()
            .map(|o| o.tag().as_bytes())
            .chain([&b""[..]])
        {
            assert_eq!(
                Fips204MlDsa65.verify(ctx, &msg, &s.key.pq, &pq),
                Err(CryptoError::Mismatch),
                "{d:?}: fips204, bare msg"
            );
            assert!(
                !ml_dsa_crate_verify(ctx, &msg, &s.key.pq, &pq),
                "{d:?}: ml-dsa, bare msg"
            );
            // Nor does the domain tag as ctx rescue `M'`.
            assert_eq!(
                Fips204MlDsa65.verify(ctx, &m2, &s.key.pq, &pq).is_ok(),
                ctx.is_empty(),
                "{d:?}: M' under ctx {ctx:?}"
            );
        }

        // M' of another domain or another id pair: refused.
        for other in Domain::ALL.iter().copied().filter(|o| *o != d) {
            assert_eq!(
                Fips204MlDsa65.verify(&[], &framed(other, &msg), &s.key.pq, &pq),
                Err(CryptoError::Mismatch),
                "{d:?} half under {other:?}"
            );
        }
        let other_ids = hybrid_message(d, AlgorithmId::Secp256k1Keccak.id(), 0x0003, &msg);
        assert_eq!(
            Fips204MlDsa65.verify(&[], &other_ids, &s.key.pq, &pq),
            Err(CryptoError::Mismatch)
        );

        // Lab EIP-8355 precompile model. The bare message gives 0; `M'` gives 1, so a contract
        // can check the half, but only as a signature over `M'`.
        let bare = [s.key.pq.as_ref(), pq.as_ref(), msg.as_slice()].concat();
        assert_eq!(MLDSA65.run(&bare), [0u8; 32], "{d:?}: VERIFY_MLDSA65 bare");
        let input = [s.key.pq.as_ref(), pq.as_ref(), m2.as_slice()].concat();
        assert_eq!(MLDSA65.run(&input), ONE, "{d:?}: VERIFY_MLDSA65 over M'");
    }
}

/// Control for the precompile row: the same key and message signed with an empty `ctx` give
/// output 1, so the 0 above comes from the context alone, not from the input layout.
#[test]
fn precompile_control_empty_ctx_signature_is_accepted() {
    let s = signer();
    let msg = msg_for(Domain::TxTyped);
    let sig = s.pq.try_sign_with_seed(&[0x33; 32], &msg, &[]).unwrap();
    let input = [s.key.pq.as_ref(), sig.as_slice(), msg.as_slice()].concat();
    assert_eq!(MLDSA65.run(&input), ONE);
}

/// The classical half, cut out. It signs `keccak256(M')`, so every verifier that checks the plain
/// digest `keccak256(msg)` refuses it; only the digest of `M'` recovers the signer.
#[test]
fn stripped_classical_half_in_each_verifier_context() {
    let s = signer();
    let want = Address::from_slice(&s.key.classical.bytes);
    let ec_run = |digest: &[u8], sig: &[u8]| {
        // revm `=43.0.3` ECRECOVER input: digest, a 32-byte `v` of 27 or 28, then `r` and `s`.
        let mut v = [0u8; 32];
        v[31] = 27 + sig[64];
        let input = [digest, &v, &sig[..64]].concat();
        let out = ec_recover_run(&input, 3_000).unwrap().bytes;
        (out.len() == 32).then(|| Address::from_slice(&out[12..]))
    };
    for d in Domain::ALL.iter().copied() {
        let msg = msg_for(d);
        let plain = keccak256(&msg);
        let m2 = keccak256(framed(d, &msg));
        let classical = HybridSignature::decode(ML_DSA_65, &sign_hybrid(&s, d, &msg))
            .unwrap()
            .classical;

        // Over the plain digest: refused by the seal helper, ECRECOVER and the registry path.
        assert_ne!(ecrecover(&plain, &classical.bytes), Ok(want), "{d:?}");
        assert_ne!(
            ec_run(plain.as_slice(), &classical.bytes),
            Some(want),
            "{d:?}: ECRECOVER"
        );
        for other in Domain::ALL.iter().copied() {
            assert_ne!(
                Secp256k1Verifier
                    .recover(other, &plain, &classical)
                    .map(|a| a.as_slice() == s.key.classical.bytes.as_ref()),
                Ok(true),
                "{d:?} half verified over msg as {other:?}"
            );
        }
        // Over `keccak256(M')` it is a plain ECDSA signature of that digest.
        assert_eq!(ecrecover(&m2, &classical.bytes), Ok(want), "{d:?}");
        assert_eq!(
            ec_run(m2.as_slice(), &classical.bytes),
            Some(want),
            "{d:?}: ECRECOVER M'"
        );
        // The typed-tx low-S rule holds for the cut-out half.
        assert!(is_low_s(&classical.bytes), "{d:?}");
    }
}

/// Decision A of the digest record: the PQ part signs the preimage. A PQ signature over the
/// 32-byte Keccak-256 digest (the old option C shape) is refused for the preimage, and a hybrid
/// signature built that way fails `verify_hybrid`.
#[test]
fn a_pq_signature_over_the_digest_does_not_verify_for_the_preimage() {
    let s = signer();
    let d = Domain::VoteV2;
    let msg = msg_for(d);
    let digest_sig =
        s.pq.try_sign_with_seed(&[0x33; 32], keccak256(framed(d, &msg)).as_slice(), &[])
            .unwrap();
    assert_eq!(
        Fips204MlDsa65.verify(&[], &framed(d, &msg), &s.key.pq, &digest_sig),
        Err(CryptoError::Mismatch)
    );
    let mut sig = HybridSignature::decode(ML_DSA_65, &sign_hybrid(&s, d, &msg)).unwrap();
    sig.pq = digest_sig.to_vec().into();
    assert_eq!(
        verify_hybrid(
            &Secp256k1Verifier,
            &Fips204MlDsa65,
            &lab_active,
            d,
            &msg,
            &s.key,
            &sig
        ),
        Err(CryptoError::Mismatch)
    );
}
