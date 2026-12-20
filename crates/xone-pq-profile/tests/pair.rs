//! Pair verify and signing keys. The keys are made from byte-pattern seeds inside the test.
#![allow(clippy::expect_used)] // test helper functions

use fips204::ml_dsa_65 as f;
use fips204::traits::{KeyGen, SerDes, Verifier as _};
use xone_pq_profile::keys::{FalconKey, LeanKey, MlDsaKey, PqSigningKey, SignError};
use xone_pq_profile::msg::{trailer_ok, Intent, Kind, LeafRule, TRAILER_MAGIC};
use xone_pq_profile::pair::PqPair;

const SEED: [u8; 32] = [0x50; 32];

fn intent(kind: Kind, round: u64) -> Intent {
    Intent {
        kind,
        chain_id: 0x007a_69b0,
        genesis: [0x11; 32],
        fork_id: 0xb0b0_0001,
        profile_id: 1,
        round,
        epoch: round / 900,
        gap: 0,
        keyset_version: 1,
        keyset_hash: [0x22; 32],
        payload: if kind == Kind::Timeout {
            [0; 32]
        } else {
            [0x33; 32]
        },
    }
}

fn lean() -> LeanKey {
    LeanKey::pruned(&SEED, 0, 63).expect("non-empty range")
}

fn mldsa() -> MlDsaKey {
    MlDsaKey::from_seed(&[0x60; 32])
}

/// The second implementation: `fips204` verifies with the context and must agree with `ml-dsa`.
fn fips_verify(pk: &[u8], m: &[u8], kind: Kind, sig: &[u8]) -> bool {
    let pk = f::PublicKey::try_from_bytes(pk.try_into().expect("1952 bytes")).expect("public key");
    pk.verify(m, sig.try_into().expect("3309 bytes"), kind.tag())
}

#[test]
fn pair_sizes_match_library() {
    assert_eq!(
        PqPair::EcdsaLeanXmss.sizes(),
        (lean_xmss::PUB_KEY_SIZE, lean_xmss::SIG_SIZE)
    );
    assert_eq!(PqPair::EcdsaLeanXmss.sizes(), (36, 1_894));
    assert_eq!(PqPair::EcdsaMlDsa65.sizes(), (f::PK_LEN, f::SIG_LEN));
    assert_eq!(PqPair::EcdsaMlDsa65.sizes(), (1_952, 3_309));
    assert!(PqPair::EcdsaLeanXmss.stateful() && !PqPair::EcdsaMlDsa65.stateful());
    // real keys and signatures have those sizes
    let m = intent(Kind::Vote, 1791).msg36();
    let (l, d) = (lean(), mldsa());
    assert_eq!(l.public_key().len(), 36);
    assert_eq!(l.sign(1, &m, Kind::Vote).unwrap().len(), 1_894);
    assert_eq!(d.public_key().len(), 1_952);
    assert_eq!(d.sign(0, &m, Kind::Vote).unwrap().len(), 3_309);
}

#[test]
fn both_pairs_sign_and_verify_each_kind() {
    let rule = LeafRule {
        origin_round: 1,
        stride: 3,
        epoch_len: 900,
        gap_len: 450,
    };
    let (l, d) = (lean(), mldsa());
    for kind in Kind::ALL {
        let i = intent(kind, 5);
        let m = i.msg36();
        let leaf = rule.leaf(&i).unwrap();
        let sig = l.sign(leaf, &m, kind).unwrap();
        assert_eq!(
            PqPair::EcdsaLeanXmss.verify(&l.public_key(), &m, kind, &sig),
            Some(Some(leaf))
        );
        let sig = d.sign(0, &m, kind).unwrap();
        assert_eq!(
            PqPair::EcdsaMlDsa65.verify(&d.public_key(), &m, kind, &sig),
            Some(None)
        );
    }
    // another key, another message, a flipped bit and a wrong length are refused
    let m = intent(Kind::Vote, 5).msg36();
    let sig = l.sign(1, &m, Kind::Vote).unwrap();
    let other = LeanKey::pruned(&[0x51; 32], 0, 63).unwrap();
    assert_eq!(
        PqPair::EcdsaLeanXmss.verify(&other.public_key(), &m, Kind::Vote, &sig),
        None
    );
    let m2 = intent(Kind::Vote, 6).msg36();
    assert_eq!(
        PqPair::EcdsaLeanXmss.verify(&l.public_key(), &m2, Kind::Vote, &sig),
        None
    );
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert_eq!(
        PqPair::EcdsaLeanXmss.verify(&l.public_key(), &m, Kind::Vote, &bad),
        None
    );
    assert_eq!(
        PqPair::EcdsaLeanXmss.verify(&l.public_key(), &m, Kind::Vote, &sig[1..]),
        None
    );
    assert_eq!(
        PqPair::EcdsaLeanXmss.verify(&l.public_key()[1..], &m, Kind::Vote, &sig),
        None
    );
    let sig = d.sign(0, &m, Kind::Vote).unwrap();
    let mut bad = sig.clone();
    bad[10] ^= 1;
    assert_eq!(
        PqPair::EcdsaMlDsa65.verify(&d.public_key(), &m, Kind::Vote, &bad),
        None
    );
    assert_eq!(
        PqPair::EcdsaMlDsa65.verify(&d.public_key(), &m, Kind::Vote, &sig[1..]),
        None
    );
    assert_eq!(
        PqPair::EcdsaMlDsa65.verify(&d.public_key()[1..], &m, Kind::Vote, &sig),
        None
    );
}

#[test]
fn leaf_zero_and_pop_kind_never_verify_as_consensus() {
    // no consensus message maps to leaf 0, under either stride, for any round or kind
    for stride in [3u64, 4] {
        let rule = LeafRule {
            origin_round: 1790,
            stride,
            epoch_len: 900,
            gap_len: 450,
        };
        for round in [1790u64, 1791, 5_000, 1_000_000] {
            for kind in Kind::ALL {
                for gap in [0u64, 450, 1350] {
                    let i = Intent {
                        gap,
                        ..intent(kind, round)
                    };
                    assert_ne!(
                        rule.leaf(&i),
                        Ok(0),
                        "stride {stride} round {round} {kind:?}"
                    );
                }
            }
        }
    }
    // a leaf-0 signature verifies as a signature and carries leaf 0, which the rule never wants
    let l = lean();
    let m = intent(Kind::Vote, 1791).msg36();
    let sig = l.sign(0, &m, Kind::Vote).unwrap();
    assert_eq!(
        PqPair::EcdsaLeanXmss.verify(&l.public_key(), &m, Kind::Vote, &sig),
        Some(Some(0))
    );
    // the proof-of-possession code 4 is not a consensus kind: no kind has it, and a message that
    // carries it is refused under every consensus kind by both pairs
    assert_eq!(Kind::from_code(4), None);
    assert_eq!(Kind::from_code(0), None);
    let mut pop = m;
    pop[35] = 4;
    for kind in Kind::ALL {
        assert!(!trailer_ok(&pop, kind));
        assert_eq!(
            PqPair::EcdsaLeanXmss.verify(&l.public_key(), &pop, kind, &sig),
            None
        );
        assert_eq!(
            PqPair::EcdsaMlDsa65.verify(&mldsa().public_key(), &pop, kind, &[0u8; 3_309]),
            None
        );
        assert_eq!(l.sign(1, &pop, kind), Err(SignError::Trailer));
        assert_eq!(mldsa().sign(0, &pop, kind), Err(SignError::Trailer));
    }
}

#[test]
fn kind_trailer_mismatch_refused() {
    let m = intent(Kind::Vote, 1791).msg36();
    assert!(trailer_ok(&m, Kind::Vote));
    assert_eq!(m[32..35], TRAILER_MAGIC);
    assert!(!trailer_ok(&m, Kind::Timeout) && !trailer_ok(&m, Kind::Seal));
    let mut bad_magic = m;
    bad_magic[32] ^= 1;
    assert!(!trailer_ok(&bad_magic, Kind::Vote));
    let (l, d) = (lean(), mldsa());
    for other in [Kind::Timeout, Kind::Seal] {
        assert_eq!(l.sign(1, &m, other), Err(SignError::Trailer));
        assert_eq!(d.sign(0, &m, other), Err(SignError::Trailer));
    }
    let sig = l.sign(1, &m, Kind::Vote).unwrap();
    assert_eq!(
        PqPair::EcdsaLeanXmss.verify(&l.public_key(), &bad_magic, Kind::Vote, &sig),
        None
    );
    assert_eq!(
        PqPair::EcdsaLeanXmss.verify(&l.public_key(), &m, Kind::Timeout, &sig),
        None
    );
    // each kind gives another message, so a vote signature is not a timeout signature
    assert_ne!(
        intent(Kind::Vote, 5).msg36(),
        intent(Kind::Timeout, 5).msg36()
    );
}

#[test]
fn mldsa_context_binds_kind() {
    let k = mldsa();
    let m = intent(Kind::Vote, 1791).msg36();
    let pk = k.public_key();
    // the same seed gives the same key in the second implementation
    let (fpk, _) = f::KG::keygen_from_seed(&[0x60; 32]);
    assert_eq!(fpk.into_bytes().as_slice(), pk.as_slice());
    let sig = k.sign(0, &m, Kind::Vote).unwrap();
    assert_eq!(
        PqPair::EcdsaMlDsa65.verify(&pk, &m, Kind::Vote, &sig),
        Some(None)
    );
    assert!(fips_verify(&pk, &m, Kind::Vote, &sig));
    // under another kind's context both libraries refuse (the trailer check would refuse first,
    // so the rebuilt message is made to carry the other kind's trailer as well)
    for other in [Kind::Timeout, Kind::Seal] {
        assert!(
            !fips_verify(&pk, &m, other, &sig),
            "fips204 under {other:?}"
        );
        let mut forged = m;
        forged[35] = other.code();
        assert_eq!(PqPair::EcdsaMlDsa65.verify(&pk, &forged, other, &sig), None);
    }
    // hedged: two signatures of one message differ and both verify, in both libraries
    let sig2 = k.sign(0, &m, Kind::Vote).unwrap();
    assert_ne!(sig, sig2);
    assert_eq!(
        PqPair::EcdsaMlDsa65.verify(&pk, &m, Kind::Vote, &sig2),
        Some(None)
    );
    assert!(fips_verify(&pk, &m, Kind::Vote, &sig2));
}

/// The input boundary NIST ACVP leaves out: an ML-DSA-65 key or signature that is empty, one
/// byte short or one byte long is refused by the node verifier, without a panic.
#[test]
fn mldsa_wrong_length_key_or_signature_refused() {
    let k = mldsa();
    let m = intent(Kind::Vote, 1791).msg36();
    let (pk, sig) = (k.public_key(), k.sign(0, &m, Kind::Vote).unwrap());
    let v = |pk: &[u8], sig: &[u8]| PqPair::EcdsaMlDsa65.verify(pk, &m, Kind::Vote, sig);
    assert_eq!(v(&pk, &sig), Some(None));
    for n in [0, 1_951, 1_953] {
        let mut bad = pk.clone();
        bad.resize(n, 0);
        assert_eq!(v(&bad, &sig), None, "public key of {n} bytes");
    }
    for n in [0, 3_308, 3_310] {
        let mut bad = sig.clone();
        bad.resize(n, 0);
        assert_eq!(v(&pk, &bad), None, "signature of {n} bytes");
    }
}

#[test]
fn lean_sign_outside_range_is_refused_before_library_call() {
    let l = lean();
    let m = intent(Kind::Vote, 1791).msg36();
    // the library would panic at leaf 64; the key returns an error instead
    assert_eq!(
        l.sign(64, &m, Kind::Vote),
        Err(SignError::LeafOutsideRange {
            leaf: 64,
            first: 0,
            last: 63
        })
    );
    assert_eq!(
        l.sign(u32::MAX, &m, Kind::Vote),
        Err(SignError::LeafOutsideRange {
            leaf: u32::MAX,
            first: 0,
            last: 63
        })
    );
    assert!(l.sign(63, &m, Kind::Vote).is_ok());
    let high = LeanKey::pruned(&SEED, 10, 12).unwrap();
    assert_eq!(high.key_range(), (10, 12));
    assert_eq!(
        high.sign(9, &m, Kind::Vote),
        Err(SignError::LeafOutsideRange {
            leaf: 9,
            first: 10,
            last: 12
        })
    );
    assert!(
        LeanKey::pruned(&SEED, 5, 4).is_none(),
        "an empty range builds no key"
    );
}

#[test]
fn lean_key_cache_round_trips_and_refuses_a_mismatch() {
    let l = lean();
    let cache = l.cache();
    let back = LeanKey::from_cache(&SEED, &l.public_key(), &cache).expect("cache loads");
    assert_eq!(
        (back.key_range(), back.public_key()),
        (l.key_range(), l.public_key())
    );
    let m = intent(Kind::Seal, 1791).msg36();
    let sig = back.sign(3, &m, Kind::Seal).unwrap();
    assert_eq!(
        PqPair::EcdsaLeanXmss.verify(&l.public_key(), &m, Kind::Seal, &sig),
        Some(Some(3))
    );
    assert!(LeanKey::from_cache(&[0x51; 32], &l.public_key(), &cache).is_none());
    assert!(LeanKey::from_cache(&SEED, &l.public_key(), &cache[..cache.len() - 1]).is_none());
}

#[test]
fn round_only_form_zeroes_head_fields() {
    let base = Intent {
        gap: 450,
        epoch: 2,
        ..intent(Kind::Timeout, 1800)
    };
    let ro = base.round_only_timeout(9);
    assert_eq!(
        (
            ro.epoch,
            ro.gap,
            ro.keyset_version,
            ro.keyset_hash,
            ro.payload
        ),
        (0, 0, 0, [0; 32], [0; 32])
    );
    // kept: the kind, chain, genesis, fork and round; the profile id is the caller's
    assert_eq!(
        (
            ro.kind,
            ro.chain_id,
            ro.genesis,
            ro.fork_id,
            ro.round,
            ro.profile_id
        ),
        (
            Kind::Timeout,
            base.chain_id,
            base.genesis,
            base.fork_id,
            1800,
            9
        )
    );
    assert!(trailer_ok(&ro.msg36(), Kind::Timeout));
    // two head views of one round sign the same bytes; the legacy form differs by head view
    let other_view = Intent {
        gap: 1350,
        epoch: 3,
        keyset_version: 7,
        ..base
    };
    assert_eq!(
        base.round_only_timeout(9).msg36(),
        other_view.round_only_timeout(9).msg36()
    );
    assert_ne!(base.msg36(), other_view.msg36());
    // the form is another message than the legacy timeout, and another profile id is another message
    assert_ne!(ro.msg36(), base.msg36());
    assert_ne!(ro.msg36(), base.round_only_timeout(10).msg36());
    // a vote is turned into a timeout, never kept as a vote
    assert_eq!(
        intent(Kind::Vote, 1800).round_only_timeout(9).kind,
        Kind::Timeout
    );
}

/// Falcon-512: 897-byte key, 666-byte signature with the scheme table's header (0x29), every kind
/// signs and verifies, the kind's context is bound, and a tampered or wrong-length input is refused.
#[test]
fn falcon512_signs_and_verifies_each_kind_and_refuses_tampering() {
    let p = PqPair::EcdsaFalcon512;
    assert_eq!(p.sizes(), (897, 666));
    assert!(!p.stateful());
    let k = FalconKey::from_seed(&[0x70; 32]);
    let pk = k.public_key();
    assert_eq!((pk.len(), pk[0]), (897, 0x09));
    for kind in Kind::ALL {
        let m = intent(kind, 5).msg36();
        let sig = k.sign(0, &m, kind).unwrap();
        assert_eq!((sig.len(), sig[0]), (666, 0x29));
        assert_eq!(p.verify(&pk, &m, kind, &sig), Some(None), "{kind:?}");
        // the kind's context is bound: the same signature under another kind's trailer and context
        for other in Kind::ALL.into_iter().filter(|o| *o != kind) {
            let mut forged = m;
            forged[35] = other.code();
            assert_eq!(
                p.verify(&pk, &forged, other, &sig),
                None,
                "{kind:?} as {other:?}"
            );
        }
    }
    let m = intent(Kind::Vote, 5).msg36();
    let sig = k.sign(0, &m, Kind::Vote).unwrap();
    let v = |pk: &[u8], m: &[u8; 36], sig: &[u8]| p.verify(pk, m, Kind::Vote, sig);
    // randomized: two signatures of one message differ and both verify
    let sig2 = k.sign(0, &m, Kind::Vote).unwrap();
    assert_ne!(sig, sig2);
    assert_eq!(v(&pk, &m, &sig2), Some(None));
    // another key, another message, a flipped salt or s2 byte, fn-dsa's own header (0x39), a non-zero pad
    assert_eq!(
        v(&FalconKey::from_seed(&[0x71; 32]).public_key(), &m, &sig),
        None
    );
    assert_eq!(v(&pk, &intent(Kind::Vote, 6).msg36(), &sig), None);
    for (i, x) in [(10, 1), (300, 0x40), (0, 0x10), (665, 1)] {
        let mut bad = sig.clone();
        bad[i] ^= x;
        assert_eq!(v(&pk, &m, &bad), None, "byte {i}");
    }
    let mut bad_pk = pk.clone();
    bad_pk[500] ^= 1;
    assert_eq!(v(&bad_pk, &m, &sig), None);
    for n in [0, 665, 667] {
        let mut bad = sig.clone();
        bad.resize(n, 0);
        assert_eq!(v(&pk, &m, &bad), None, "signature of {n} bytes");
    }
    for n in [0, 896, 898] {
        let mut bad = pk.clone();
        bad.resize(n, 0);
        assert_eq!(v(&bad, &m, &sig), None, "public key of {n} bytes");
    }
}

/// One seed gives one key (the keystore stores the seed); another seed gives another key.
#[test]
fn falcon512_key_is_a_function_of_its_seed() {
    let k = FalconKey::from_seed(&[0x70; 32]);
    assert_eq!(
        k.public_key(),
        FalconKey::from_seed(&[0x70; 32]).public_key()
    );
    assert_ne!(
        k.public_key(),
        FalconKey::from_seed(&[0x71; 32]).public_key()
    );
    let m = intent(Kind::Seal, 7).msg36();
    let sig = FalconKey::from_seed(&[0x70; 32])
        .sign(0, &m, Kind::Seal)
        .unwrap();
    assert_eq!(
        PqPair::EcdsaFalcon512.verify(&k.public_key(), &m, Kind::Seal, &sig),
        Some(None)
    );
}

/// Falcon-1024 (row 0x000a): 1,793-byte key, 1,280-byte signature with the scheme table's header (0x2a),
/// every kind signs and verifies, the kind's context is bound, and a tampered or wrong-length input is
/// refused. A Falcon-512 verifier never accepts it, nor a Falcon-1024 verifier a Falcon-512 signature.
#[test]
fn falcon1024_signs_and_verifies_each_kind_and_refuses_tampering() {
    use xone_pq_profile::keys::Falcon1024Key;
    let p = PqPair::EcdsaFalcon1024;
    assert_eq!(p.sizes(), (1_793, 1_280));
    assert!(!p.stateful());
    let k = Falcon1024Key::from_seed(&[0x70; 32]);
    let pk = k.public_key();
    assert_eq!((pk.len(), pk[0]), (1_793, 0x0a));
    for kind in Kind::ALL {
        let m = intent(kind, 5).msg36();
        let sig = k.sign(0, &m, kind).unwrap();
        assert_eq!((sig.len(), sig[0]), (1_280, 0x2a));
        assert_eq!(p.verify(&pk, &m, kind, &sig), Some(None), "{kind:?}");
        for other in Kind::ALL.into_iter().filter(|o| *o != kind) {
            let mut forged = m;
            forged[35] = other.code();
            assert_eq!(
                p.verify(&pk, &forged, other, &sig),
                None,
                "{kind:?} as {other:?}"
            );
        }
    }
    let m = intent(Kind::Vote, 5).msg36();
    let sig = k.sign(0, &m, Kind::Vote).unwrap();
    let v = |pk: &[u8], m: &[u8; 36], sig: &[u8]| p.verify(pk, m, Kind::Vote, sig);
    let sig2 = k.sign(0, &m, Kind::Vote).unwrap();
    assert_ne!(sig, sig2);
    assert_eq!(v(&pk, &m, &sig2), Some(None));
    assert_eq!(
        v(
            &Falcon1024Key::from_seed(&[0x71; 32]).public_key(),
            &m,
            &sig
        ),
        None
    );
    assert_eq!(v(&pk, &intent(Kind::Vote, 6).msg36(), &sig), None);
    for (i, x) in [(10, 1), (600, 0x40), (0, 0x10), (1_279, 1)] {
        let mut bad = sig.clone();
        bad[i] ^= x;
        assert_eq!(v(&pk, &m, &bad), None, "byte {i}");
    }
    let mut bad_pk = pk.clone();
    bad_pk[1_000] ^= 1;
    assert_eq!(v(&bad_pk, &m, &sig), None);
    for n in [0, 1_279, 1_281] {
        let mut bad = sig.clone();
        bad.resize(n, 0);
        assert_eq!(v(&pk, &m, &bad), None, "signature of {n} bytes");
    }
    for n in [0, 1_792, 1_794] {
        let mut bad = pk.clone();
        bad.resize(n, 0);
        assert_eq!(v(&bad, &m, &sig), None, "public key of {n} bytes");
    }
    // no cross-degree acceptance
    assert_eq!(
        PqPair::EcdsaFalcon512.verify(&pk, &m, Kind::Vote, &sig),
        None
    );
    let k512 = FalconKey::from_seed(&[0x70; 32]);
    let s512 = k512.sign(0, &m, Kind::Vote).unwrap();
    assert_eq!(v(&k512.public_key(), &m, &s512), None);
    // one seed gives one key
    assert_eq!(pk, Falcon1024Key::from_seed(&[0x70; 32]).public_key());
}
