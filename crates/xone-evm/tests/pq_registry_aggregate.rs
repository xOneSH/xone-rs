//! The devnet PQ scheme registry (`xone_evm::precompiles::PQ_DEVNET_SCHEMES`) and the aggregate
//! verify, with real signatures only: ML-DSA-44, -65 and -87 signed here by a second
//! implementation (fips204), SLH-DSA-SHA2-128s from the Bor vectors and the other eleven FIPS 205
//! sets signed by a second implementation (slh-dsa, RustCrypto) and verified by fips205, Falcon-512
//! and Falcon-1024 from the NIST round 3 KATs. Run with `--features pq-devnet`.

#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{hex, Address, Bytes};
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use xone_chainspec::Network;
use xone_evm::precompiles::{
    pq_devnet_aggregate_gas, pq_devnet_scheme as scheme, pq_devnet_verify,
    pq_devnet_verify_aggregate, pq_devnet_verify_gas, row, Outcome, PrecompileRow,
    PQ_AGGREGATE_BASE_GAS, PQ_DEVNET_SCHEMES,
};
use xone_primitives::pq_aggregate::{
    commitment, verify_aggregate, AggregateError, PqAggregate, PqAggregateEntry, BYTE_CAP,
};
use xone_primitives::pq_scheme::{
    PqReject, PqScheme as _, PqSchemeInfo, FALCON_1024, FALCON_512, LEAN_XMSS_2L16, ML_DSA_44,
    ML_DSA_65, ML_DSA_87, SCHEMES, SLH_DSA_SHA2_128F, SLH_DSA_SHA2_128S, SLH_DSA_SHA2_192F,
    SLH_DSA_SHA2_192S, SLH_DSA_SHA2_256F, SLH_DSA_SHA2_256S, SLH_DSA_SHAKE_128F,
    SLH_DSA_SHAKE_128S, SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_192S, SLH_DSA_SHAKE_256F,
    SLH_DSA_SHAKE_256S,
};
use xone_primitives::{never_active, pq_sizes};

const SLH_TSV: &str = include_str!("../../../labs/pq/testdata/bor-2516/slhdsa-sha2-128s.tsv");
const FALCON_KAT: &str = include_str!("../../../labs/pq/testdata/falcon512-KAT.rsp");
const FALCON_1024_KAT: &str = include_str!("../../../labs/pq/testdata/falcon1024-KAT.rsp");

/// (scheme id, public key, message, signature)
type Signed = (u16, Vec<u8>, Vec<u8>, Vec<u8>);

macro_rules! mldsa_signer {
    ($name:ident, $m:ident, $id:expr) => {
        fn $name(seed: u8, msg: &[u8]) -> Signed {
            let (pk, sk) = fips204::$m::KG::keygen_from_seed(&[seed; 32]);
            let sig = sk.try_sign_with_seed(&[7; 32], msg, &[]).unwrap();
            ($id, pk.into_bytes().to_vec(), msg.to_vec(), sig.to_vec())
        }
    };
}
mldsa_signer!(mldsa44, ml_dsa_44, ML_DSA_44.id);
mldsa_signer!(mldsa65, ml_dsa_65, ML_DSA_65.id);
mldsa_signer!(mldsa87, ml_dsa_87, ML_DSA_87.id);

/// An SLH-DSA set of the registry signed by slh-dsa (RustCrypto), pure mode, empty context, the
/// deterministic variant, from seeds of `seed`; the key is `pk_seed || pk_root`, so a seed is
/// `public_key / 2` bytes.
macro_rules! slh_signer {
    ($name:ident, $set:ty, $info:expr) => {
        fn $name(seed: u8, msg: &[u8]) -> Signed {
            let n = $info.public_key / 2;
            let sk = slh_dsa::SigningKey::<$set>::slh_keygen_internal(
                &vec![seed; n],
                &vec![seed ^ 0x55; n],
                &vec![seed ^ 0xaa; n],
            );
            let sig = sk.try_sign_with_context(msg, &[], None).unwrap();
            let vk: &slh_dsa::VerifyingKey<$set> = sk.as_ref();
            ($info.id, vk.to_vec(), msg.to_vec(), sig.to_vec())
        }
    };
}
slh_signer!(sha2_128f, slh_dsa::Sha2_128f, SLH_DSA_SHA2_128F);
slh_signer!(sha2_192s, slh_dsa::Sha2_192s, SLH_DSA_SHA2_192S);
slh_signer!(sha2_192f, slh_dsa::Sha2_192f, SLH_DSA_SHA2_192F);
slh_signer!(sha2_256s, slh_dsa::Sha2_256s, SLH_DSA_SHA2_256S);
slh_signer!(sha2_256f, slh_dsa::Sha2_256f, SLH_DSA_SHA2_256F);
slh_signer!(shake_128s, slh_dsa::Shake128s, SLH_DSA_SHAKE_128S);
slh_signer!(shake_128f, slh_dsa::Shake128f, SLH_DSA_SHAKE_128F);
slh_signer!(shake_192s, slh_dsa::Shake192s, SLH_DSA_SHAKE_192S);
slh_signer!(shake_192f, slh_dsa::Shake192f, SLH_DSA_SHAKE_192F);
slh_signer!(shake_256s, slh_dsa::Shake256s, SLH_DSA_SHAKE_256S);
slh_signer!(shake_256f, slh_dsa::Shake256f, SLH_DSA_SHAKE_256F);

/// A signer for every id of the registry but the two with fixed vectors (SLH-DSA-SHA2-128s from
/// Bor, the Falcon KATs): a fresh key from `seed` signing `msg`.
fn signed(id: u16, seed: u8, msg: &[u8]) -> Signed {
    match id {
        0x0002 => mldsa65(seed, msg),
        0x0003 => mldsa87(seed, msg),
        0x0008 => mldsa44(seed, msg),
        0x000b => sha2_128f(seed, msg),
        0x000c => sha2_192s(seed, msg),
        0x000d => sha2_192f(seed, msg),
        0x000e => sha2_256s(seed, msg),
        0x000f => sha2_256f(seed, msg),
        0x0010 => shake_128s(seed, msg),
        0x0011 => shake_128f(seed, msg),
        0x0012 => shake_192s(seed, msg),
        0x0013 => shake_192f(seed, msg),
        0x0014 => shake_256s(seed, msg),
        0x0015 => shake_256f(seed, msg),
        _ => panic!("no signer for {id:#06x}"),
    }
}

/// The valid Bor SLH-DSA rows, split as `pk ++ sig ++ msg`.
fn slh(n: usize) -> Signed {
    let input = SLH_TSV
        .lines()
        .filter(|l| !l.starts_with('#') && l.split('\t').nth(1) == Some("1"))
        .map(|l| hex::decode(l.split('\t').nth(2).unwrap()).unwrap())
        .nth(n)
        .unwrap();
    let (pk, rest) = input.split_at(SLH_DSA_SHA2_128S.public_key);
    let (sig, msg) = rest.split_at(SLH_DSA_SHA2_128S.signature);
    (
        SLH_DSA_SHA2_128S.id,
        pk.to_vec(),
        msg.to_vec(),
        sig.to_vec(),
    )
}

/// KAT vector `n` of Falcon-512 as the registry's 666-byte padded signature (header, nonce, s2,
/// zeros).
fn falcon(n: usize) -> Signed {
    falcon_kat(FALCON_KAT, &FALCON_512, n)
}

/// KAT vector `n` of Falcon-1024 as the registry's 1,280-byte padded signature. Vector 82 is the
/// one whose signature is 1,281 bytes and has no padded form, so `n` must not be 82.
fn falcon1024(n: usize) -> Signed {
    assert_ne!(n, 82);
    falcon_kat(FALCON_1024_KAT, &FALCON_1024, n)
}

fn falcon_kat(text: &str, row: &PqSchemeInfo, n: usize) -> Signed {
    let (mut mlen, mut pk, mut seen) = (0usize, Vec::new(), 0);
    for l in text.lines() {
        if let Some(v) = l.strip_prefix("mlen = ") {
            mlen = v.trim().parse().unwrap();
        } else if let Some(v) = l.strip_prefix("pk = ") {
            pk = hex::decode(v.trim()).unwrap();
        } else if let Some(v) = l.strip_prefix("sm = ") {
            if seen == n {
                let sm = hex::decode(v.trim()).unwrap();
                let (nonce, rest) = sm[2..].split_at(40);
                let (msg, rest) = rest.split_at(mlen);
                let mut sig = vec![rest[0]];
                sig.extend_from_slice(nonce);
                sig.extend_from_slice(&rest[1..]);
                sig.resize(row.signature, 0);
                return (row.id, pk, msg.to_vec(), sig);
            }
            seen += 1;
        }
    }
    panic!("no KAT {n}");
}

/// One signature of every scheme of the registry, in id order. The slow-signing SLH-DSA sets are in
/// it; a test that signs it signs eleven FIPS 205 sets, so only one test does.
fn every_scheme() -> Vec<Signed> {
    let mut all = mixed_schemes();
    for id in [0x000c, 0x000e, 0x0010, 0x0012, 0x0014] {
        all.push(signed(id, 4, b"a FIPS 205 set"));
    }
    all.sort_by_key(|s| s.0);
    all
}

/// One signature of the registry's ML-DSA, Falcon and SLH-DSA-SHA2-128s rows and of the six fast
/// ("f") FIPS 205 sets, in id order: every family, the two Falcon sizes and both hash families.
fn mixed_schemes() -> Vec<Signed> {
    let mut all = vec![
        mldsa65(2, b"sixty-five"),
        mldsa87(3, b"eighty-seven"),
        slh(0),
        mldsa44(1, b"forty-four"),
        falcon(0),
        falcon1024(0),
    ];
    for id in [0x000b, 0x000d, 0x000f, 0x0011, 0x0013, 0x0015] {
        all.push(signed(id, 4, b"a FIPS 205 set"));
    }
    all.sort_by_key(|s| s.0);
    all
}

/// The ids of `mixed_schemes`, in id order.
const MIXED_IDS: [u16; 12] = [
    0x0002, 0x0003, 0x0004, 0x0008, 0x0009, 0x000a, 0x000b, 0x000d, 0x000f, 0x0011, 0x0013, 0x0015,
];

/// Every id of the registry with a verifier, in id order.
const REGISTRY_IDS: [u16; 17] = [
    0x0002, 0x0003, 0x0004, 0x0008, 0x0009, 0x000a, 0x000b, 0x000c, 0x000d, 0x000e, 0x000f, 0x0010,
    0x0011, 0x0012, 0x0013, 0x0014, 0x0015,
];

fn entry((scheme, pk, msg, sig): &Signed) -> PqAggregateEntry {
    PqAggregateEntry {
        scheme: *scheme,
        public_key: Bytes::copy_from_slice(pk),
        message: Bytes::copy_from_slice(msg),
        signature: Bytes::copy_from_slice(sig),
    }
}

fn devnet_active(id: u16) -> bool {
    scheme(id).is_some()
}

/// The registry is the table: one verifier for each row with an EVM verify gas, each verifier's row
/// is the table's, and `pq_devnet_verify_gas` is the row's schedule.
#[test]
fn the_devnet_registry_is_the_table() {
    let want: Vec<u16> = SCHEMES
        .iter()
        .filter(|s| s.verify_base_gas.is_some())
        .map(|s| s.id)
        .collect();
    let got: Vec<u16> = PQ_DEVNET_SCHEMES.iter().map(|s| s.info().id).collect();
    assert_eq!(got, want);
    assert_eq!(want, REGISTRY_IDS);
    for s in &PQ_DEVNET_SCHEMES {
        let row = s.info();
        assert_eq!(Some(row), SCHEMES.iter().find(|r| r.id == row.id));
        for len in [0, 1, 32, 33, 1000] {
            assert_eq!(
                Some(pq_devnet_verify_gas(row.id, len, false)),
                row.verify_gas(len)
            );
            assert_eq!(
                Some(pq_devnet_verify_gas(row.id, len, true)),
                row.verify_gas_at(len, true)
            );
        }
    }
    assert!(
        scheme(LEAN_XMSS_2L16.id).is_none(),
        "leanXMSS has no EVM verifier"
    );
    for id in [0u16, 1, 5, 6, 7, 0x0016, 0x0017, 0xffff] {
        assert!(scheme(id).is_none());
        assert_eq!(pq_devnet_verify_gas(id, 32, false), 0);
        assert_eq!(pq_devnet_verify_gas(id, 32, true), 0);
    }
}

/// Each scheme: the signature verifies, through the trait and through `pq_devnet_verify`; another
/// message, another key and every flipped byte position sampled are refused.
#[test]
fn every_scheme_verifies_and_refuses_a_changed_message_key_or_signature() {
    let all = every_scheme();
    for (i, (id, pk, msg, sig)) in all.iter().enumerate() {
        let s = scheme(*id).unwrap();
        assert_eq!(s.verify(pk, msg, sig), Ok(()), "{id:#06x}");
        assert!(pq_devnet_verify(*id, pk, msg, sig), "{id:#06x}");
        let mut m2 = msg.clone();
        m2.push(0);
        assert_eq!(
            s.verify(pk, &m2, sig),
            Err(PqReject::Invalid),
            "{id:#06x} message"
        );
        // another key and signature of the same scheme, or for the FIPS 205 sets the key and signature
        // of the other hash family of the same parameters (same sizes, other hash)
        let other = match *id {
            0x0009 => falcon(1),
            0x000a => falcon1024(1),
            0x0002 | 0x0003 | 0x0008 => signed(*id, 9, b"x"),
            _ => {
                let twin = [
                    (0x0004, 0x0010),
                    (0x000b, 0x0011),
                    (0x000c, 0x0012),
                    (0x000d, 0x0013),
                    (0x000e, 0x0014),
                    (0x000f, 0x0015),
                ]
                .iter()
                .find_map(|&(a, b)| (a == *id).then_some(b).or((b == *id).then_some(a)))
                .unwrap();
                all.iter().find(|o| o.0 == twin).unwrap().clone()
            }
        };
        assert!(s.verify(&other.1, msg, sig).is_err(), "{id:#06x} other key");
        assert!(
            s.verify(pk, &other.2, &other.3).is_err(),
            "{id:#06x} other signature"
        );
        for at in [0, sig.len() / 2, sig.len() - 1] {
            let mut flipped = sig.clone();
            flipped[at] ^= 0x01;
            assert!(s.verify(pk, msg, &flipped).is_err(), "{id:#06x} byte {at}");
        }
        assert!(!pq_devnet_verify(all[(i + 1) % all.len()].0, pk, msg, sig));
    }
    // one bundle of all 17 schemes
    let agg = PqAggregate::new(all.iter().map(entry).collect()).unwrap();
    let ids: Vec<u16> = agg.entries.iter().map(|e| e.scheme).collect();
    assert_eq!(ids, REGISTRY_IDS);
    assert_eq!(verify_aggregate(&agg, &scheme, &devnet_active), Ok(()));
    assert!(pq_devnet_verify_aggregate(&agg.encode().unwrap(), false).1);
}

/// Every length of key and signature but the exact one is `Malformed`, checked before decode.
#[test]
fn every_wrong_length_is_malformed() {
    for (id, pk, msg, sig) in mixed_schemes() {
        let s = scheme(id).unwrap();
        let sizes = pq_sizes(id).unwrap();
        assert_eq!((pk.len(), sig.len()), (sizes.public_key, sizes.signature));
        for cut in [0, 1, pk.len() / 2, pk.len() - 1] {
            assert_eq!(
                s.verify(&pk[..cut], &msg, &sig),
                Err(PqReject::Malformed),
                "{id:#06x}"
            );
        }
        for cut in [0, 1, sig.len() / 2, sig.len() - 1] {
            assert_eq!(
                s.verify(&pk, &msg, &sig[..cut]),
                Err(PqReject::Malformed),
                "{id:#06x}"
            );
        }
        let long_pk = [pk.as_slice(), &[0]].concat();
        let long_sig = [sig.as_slice(), &[0]].concat();
        assert_eq!(
            s.verify(&long_pk, &msg, &sig),
            Err(PqReject::Malformed),
            "{id:#06x}"
        );
        assert_eq!(
            s.verify(&pk, &msg, &long_sig),
            Err(PqReject::Malformed),
            "{id:#06x}"
        );
    }
}

#[test]
fn a_homogeneous_aggregate_verifies() {
    let signers: Vec<_> = (0..4u8).map(|i| entry(&mldsa65(i, b"one vote"))).collect();
    let agg = PqAggregate::new(signers).unwrap();
    assert_eq!(verify_aggregate(&agg, &scheme, &devnet_active), Ok(()));
    let b = agg.encode().unwrap();
    let (gas, ok) = pq_devnet_verify_aggregate(&b, false);
    assert!(ok);
    let words = u64::try_from(b.len().div_ceil(32)).unwrap();
    assert_eq!(gas, PQ_AGGREGATE_BASE_GAS + 6 * words + 4 * 16_006);
    assert_eq!(pq_devnet_aggregate_gas(&b, false), gas);
}

#[test]
fn a_heterogeneous_aggregate_verifies_and_round_trips() {
    let agg = PqAggregate::new(mixed_schemes().iter().map(entry).collect()).unwrap();
    let ids: Vec<u16> = agg.entries.iter().map(|e| e.scheme).collect();
    assert_eq!(ids, MIXED_IDS);
    assert_eq!(verify_aggregate(&agg, &scheme, &devnet_active), Ok(()));
    let b = agg.encode().unwrap();
    assert_eq!(PqAggregate::decode(&b).unwrap(), agg);
    let (gas, ok) = pq_devnet_verify_aggregate(&b, false);
    assert!(ok);
    let entries: u64 = agg
        .entries
        .iter()
        .map(|e| pq_devnet_verify_gas(e.scheme, e.message.len(), false))
        .sum();
    assert_eq!(agg.verify_gas(false), Some(entries));
    let words = u64::try_from(b.len().div_ceil(32)).unwrap();
    assert_eq!(gas, PQ_AGGREGATE_BASE_GAS + 6 * words + entries);
    assert_eq!(pq_devnet_aggregate_gas(&b, false), gas);
    // a shipping build refuses every bundle
    assert_eq!(
        verify_aggregate(&agg, &scheme, &never_active),
        Err(AggregateError::Inactive(0, 0x0002))
    );
}

/// One changed signature byte in any entry refuses the whole bundle, naming that entry.
#[test]
fn a_tampered_signature_refuses_the_bundle() {
    let agg = PqAggregate::new(mixed_schemes().iter().map(entry).collect()).unwrap();
    for i in 0..agg.entries.len() {
        let mut bad = agg.clone();
        let mut sig = bad.entries[i].signature.to_vec();
        let at = sig.len() / 3;
        sig[at] ^= 0x10;
        bad.entries[i].signature = sig.into();
        // the commitment does not cover signatures, so only the verify can catch it
        assert_eq!(bad.commitment, commitment(&bad.entries));
        assert!(
            matches!(
                verify_aggregate(&bad, &scheme, &devnet_active),
                Err(AggregateError::Signature(j, _)) if j == i
            ),
            "entry {i}"
        );
        assert!(
            !pq_devnet_verify_aggregate(&bad.encode().unwrap(), false).1,
            "entry {i}"
        );
    }
}

/// A valid signature moved under another message, or a commitment of other entries, is refused.
#[test]
fn a_mismatched_commitment_or_message_refuses_the_bundle() {
    let agg = PqAggregate::new(mixed_schemes().iter().map(entry).collect()).unwrap();
    let mut wrong = agg.clone();
    wrong.commitment.0[0] ^= 1;
    assert_eq!(
        verify_aggregate(&wrong, &scheme, &devnet_active),
        Err(AggregateError::Commitment)
    );
    assert!(!pq_devnet_verify_aggregate(&wrong.encode().unwrap(), false).1);
    let mut moved = agg.clone();
    moved.entries[0].message = Bytes::from_static(b"another message");
    assert_eq!(
        verify_aggregate(&moved, &scheme, &devnet_active),
        Err(AggregateError::Commitment)
    );
    moved.commitment = commitment(&moved.entries);
    assert_eq!(
        verify_aggregate(&moved, &scheme, &devnet_active),
        Err(AggregateError::Signature(0, PqReject::Invalid))
    );
}

/// One signer twice is refused at build and at decode, even with a fresh commitment.
#[test]
fn a_duplicate_signer_is_refused() {
    let one = entry(&mldsa65(5, b"vote"));
    let mut two = entry(&mldsa65(5, b"vote again"));
    assert_eq!(
        PqAggregate::new(vec![one.clone(), two.clone()]),
        Err(AggregateError::Duplicate(1))
    );
    two.message = one.message.clone();
    let entries = vec![one.clone(), two];
    let forged = PqAggregate {
        commitment: commitment(&entries),
        entries,
    };
    assert_eq!(
        verify_aggregate(&forged, &scheme, &devnet_active),
        Err(AggregateError::Duplicate(1))
    );
    // the wire form of the forged bundle, built by hand
    let mut b = forged.commitment.to_vec();
    b.extend_from_slice(&2u16.to_be_bytes());
    for e in &forged.entries {
        b.extend_from_slice(&e.scheme.to_be_bytes());
        b.extend_from_slice(&u32::try_from(e.message.len()).unwrap().to_be_bytes());
        b.extend_from_slice(&e.message);
        b.extend_from_slice(&e.public_key);
        b.extend_from_slice(&e.signature);
    }
    assert_eq!(PqAggregate::decode(&b), Err(AggregateError::Duplicate(1)));
    assert!(!pq_devnet_verify_aggregate(&b, false).1);
}

/// Empty, over the byte cap, and a scheme with no EVM verifier: refused, and the bytes path charges
/// only the base and per-word gas.
#[test]
fn empty_oversized_and_unverifiable_bundles_are_refused() {
    assert_eq!(PqAggregate::new(vec![]), Err(AggregateError::Empty));
    let mut empty = vec![0u8; 32];
    empty.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        pq_devnet_verify_aggregate(&empty, false),
        (PQ_AGGREGATE_BASE_GAS + 12, false)
    );
    let big = vec![0u8; BYTE_CAP + 1];
    let words = u64::try_from(big.len().div_ceil(32)).unwrap();
    assert_eq!(
        pq_devnet_verify_aggregate(&big, false),
        (PQ_AGGREGATE_BASE_GAS + 6 * words, false)
    );
    assert_eq!(
        pq_devnet_aggregate_gas(&big, false),
        PQ_AGGREGATE_BASE_GAS + 6 * words
    );
    assert_eq!(
        pq_devnet_aggregate_gas(&empty, false),
        PQ_AGGREGATE_BASE_GAS + 12
    );
    let s = slh(0);
    let huge = (s.0, s.1.clone(), vec![0u8; BYTE_CAP], s.3.clone());
    assert!(matches!(
        PqAggregate::new(vec![entry(&huge)]),
        Err(AggregateError::TooLarge(_))
    ));
    let lean = PqAggregateEntry {
        scheme: LEAN_XMSS_2L16.id,
        public_key: vec![1; LEAN_XMSS_2L16.public_key].into(),
        message: Bytes::from_static(b"m"),
        signature: vec![2; LEAN_XMSS_2L16.signature].into(),
    };
    let agg = PqAggregate::new(vec![lean]).unwrap();
    assert_eq!(
        verify_aggregate(&agg, &scheme, &|_| true),
        Err(AggregateError::UnknownScheme(0, LEAN_XMSS_2L16.id))
    );
    let b = agg.encode().unwrap();
    let words = u64::try_from(b.len().div_ceil(32)).unwrap();
    assert_eq!(
        pq_devnet_verify_aggregate(&b, false),
        (PQ_AGGREGATE_BASE_GAS + 6 * words, false)
    );
}

/// The sizes of the table are the sizes fips205 has for every FIPS 205 set, and each set has one
/// row (ids `0x0004` and `0x000b..=0x0015`): a typo in a row cannot pass.
#[test]
fn the_slh_dsa_rows_are_fips_205_table_2() {
    macro_rules! sizes {
        ($($m:ident => $row:expr),* $(,)?) => {
            [$((fips205::$m::PK_LEN, fips205::$m::SIG_LEN, $row.public_key, $row.signature, $row.id)),*]
        };
    }
    let rows = sizes!(
        slh_dsa_sha2_128s => SLH_DSA_SHA2_128S,
        slh_dsa_sha2_128f => SLH_DSA_SHA2_128F,
        slh_dsa_sha2_192s => SLH_DSA_SHA2_192S,
        slh_dsa_sha2_192f => SLH_DSA_SHA2_192F,
        slh_dsa_sha2_256s => SLH_DSA_SHA2_256S,
        slh_dsa_sha2_256f => SLH_DSA_SHA2_256F,
        slh_dsa_shake_128s => SLH_DSA_SHAKE_128S,
        slh_dsa_shake_128f => SLH_DSA_SHAKE_128F,
        slh_dsa_shake_192s => SLH_DSA_SHAKE_192S,
        slh_dsa_shake_192f => SLH_DSA_SHAKE_192F,
        slh_dsa_shake_256s => SLH_DSA_SHAKE_256S,
        slh_dsa_shake_256f => SLH_DSA_SHAKE_256F,
    );
    for (pk, sig, row_pk, row_sig, id) in rows {
        assert_eq!((pk, sig), (row_pk, row_sig), "{id:#06x}");
        assert!(scheme(id).is_some(), "{id:#06x}");
    }
    let ids: Vec<u16> = rows.iter().map(|r| r.4).collect();
    assert_eq!(ids.len(), 12);
    assert_eq!(
        ids.iter()
            .filter(|&&i| (0x0004..=0x0015).contains(&i))
            .count(),
        12
    );
}

/// The precompile map of the five qualified SLH-DSA sets (`docs/pq/algorithm-ids.md`). Only
/// SLH-DSA-SHA2-128s (`0x0004`) has an address: 0x0115. It charges the verify gas of that row, gives 1
/// for its signature and 0 for an SLH-DSA-SHAKE-128s signature of the same sizes. The SHAKE sets have
/// no address. Each of the five verifies only under its own id, as a type `0x50` verify does, and one
/// `PqAggregate` of all five verifies with the gas of its entries.
#[test]
fn the_qualified_slh_dsa_sets_map_to_0x0115_or_to_no_address() {
    let addr = |n: u16| {
        let mut a = [0u8; 20];
        a[18..].copy_from_slice(&n.to_be_bytes());
        Address::from(a)
    };
    let spec = Network::Net2040.spec();
    let off = row(
        &spec,
        &xone_evm::spec::rules(&spec, 19_800).unwrap(),
        19_800,
    );
    let on = PrecompileRow {
        pq_devnet: true,
        ..off
    };
    let added: Vec<Address> = on
        .executing()
        .difference(&off.executing())
        .copied()
        .collect();
    assert_eq!(
        added,
        [addr(0x0113), addr(0x0115)],
        "no address for a SHAKE set"
    );
    let call = |input: &[u8]| match on.call(&addr(0x0115), input, 1 << 30) {
        Some(Outcome::Success(gas, out)) => (gas, out[31]),
        _ => panic!("0x0115 is not a success"),
    };
    let sha2 = slh(0);
    let gas = pq_devnet_verify_gas(0x0004, sha2.2.len(), false);
    assert_eq!(
        call(&[sha2.1.as_slice(), &sha2.3, &sha2.2].concat()),
        (gas, 1)
    );
    let shake = signed(0x0010, 3, &sha2.2);
    assert_eq!(
        call(&[shake.1.as_slice(), &shake.3, &shake.2].concat()),
        (gas, 0)
    );

    let ids = [0x0004, 0x0010, 0x0012, 0x0014, 0x0015];
    let five: Vec<Signed> = ids
        .iter()
        .map(|&id| {
            if id == 0x0004 {
                slh(1)
            } else {
                signed(id, 4, b"five sets")
            }
        })
        .collect();
    for (id, pk, msg, sig) in &five {
        for other in ids {
            assert_eq!(
                pq_devnet_verify(other, pk, msg, sig),
                other == *id,
                "{id:#06x} as {other:#06x}"
            );
        }
    }
    let agg = PqAggregate::new(five.iter().map(entry).collect()).unwrap();
    let wire = agg.encode().unwrap();
    let entries: u64 = five
        .iter()
        .map(|(id, _, msg, _)| pq_devnet_verify_gas(*id, msg.len(), false))
        .sum();
    let words = u64::try_from(wire.len().div_ceil(32)).unwrap();
    let want = PQ_AGGREGATE_BASE_GAS + 6 * words + entries;
    assert_eq!(pq_devnet_aggregate_gas(&wire, false), want);
    assert_eq!(pq_devnet_verify_aggregate(&wire, false), (want, true));
}

/// The aggregate prices ML-DSA-87 and ML-DSA-44 like `0x0026`, `0x0114` and type `0x50`: the
/// placeholder 24,000 and 12,000 before `pqFixedVerifyBlock` or without it, the measured 30,000 and
/// 13,000 from it, with the block's rule (`XdcRules::pq_fixed_verify`). ML-DSA-65 does not move.
#[test]
fn the_aggregate_prices_ml_dsa_87_and_44_from_the_fixed_verify_block() {
    use xone_chainspec::{ChainSpec, ForkBlock};
    let agg = PqAggregate::new(vec![
        entry(&mldsa44(1, b"vote")),
        entry(&mldsa87(2, b"vote")),
        entry(&mldsa65(3, b"vote")),
    ])
    .unwrap();
    let b = agg.encode().unwrap();
    let words = u64::try_from(b.len().div_ceil(32)).unwrap();
    // each 4-byte message is one word: 6 gas on top of each base
    let total = |b44: u64, b87: u64| PQ_AGGREGATE_BASE_GAS + 6 * words + b44 + b87 + 16_000 + 3 * 6;
    let (old, new) = (total(12_000, 24_000), total(13_000, 30_000));
    assert_eq!(new - old, 7_000);
    let spec = |fixed: ForkBlock| {
        let mut s = Network::Net2040.spec();
        s.pq_block = ForkBlock::At(1801);
        s.pq_tx_block = ForkBlock::At(1802);
        s.pq_fixed_verify_block = fixed;
        s
    };
    let gas_at = |s: &ChainSpec, n: u64| {
        let fixed = xone_evm::spec::rules(s, n).unwrap().pq_fixed_verify;
        let (gas, ok) = pq_devnet_verify_aggregate(&b, fixed);
        assert!(ok, "block {n}");
        assert_eq!(pq_devnet_aggregate_gas(&b, fixed), gas, "block {n}");
        gas
    };
    let keyed = spec(ForkBlock::At(2801));
    for (n, want) in [
        (1802, old),
        (2800, old),
        (2801, new),
        (2802, new),
        (19_800, new),
    ] {
        assert_eq!(gas_at(&keyed, n), want, "block {n}");
    }
    let absent = spec(ForkBlock::Never);
    for n in [1802, 2800, 2801, 2802, 19_800] {
        assert_eq!(gas_at(&absent, n), old, "no key, block {n}");
    }
}
