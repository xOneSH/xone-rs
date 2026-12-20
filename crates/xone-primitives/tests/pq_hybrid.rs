#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! Hybrid signature groundwork: never active in this build, both parts
//! required when a lab rule activates an id, a strict encoding, and the size impact pinned.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use xone_primitives::{
    ecrecover, hybrid_message, hybrid_signature_len, never_active, pq_sizes, verify_hybrid,
    AlgorithmId, CryptoError, Domain, HybridKey, HybridSignature, PqVerifier, PublicKey,
    Secp256k1Verifier, Signature, CLASSICAL_SIG, SECP256K1_HALF_N, SECP256K1_N,
};

const ML_DSA_65: u16 = 0x0002;
const ML_KEM_768: u16 = 0x0005;
/// The preimage: both parts sign `hybrid_message(MSG)`, the classical part its `keccak256`.
const MSG: &[u8] = b"vote";

/// Lab stand-in for a PQ scheme: the "signature" is keccak(ctx | digest | key) repeated to the
/// FIPS length. Only the plumbing is under test, not a scheme.
struct LabPq(u16);

fn lab_sig(id: u16, ctx: &[u8], msg: &[u8], key: &[u8]) -> Vec<u8> {
    let h = keccak256([ctx, msg, key].concat());
    h.iter()
        .copied()
        .cycle()
        .take(pq_sizes(id).unwrap().signature)
        .collect()
}

impl PqVerifier for LabPq {
    fn algorithm(&self) -> u16 {
        self.0
    }
    fn verify(&self, ctx: &[u8], msg: &[u8], key: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if sig == lab_sig(self.0, ctx, msg, key).as_slice() {
            Ok(())
        } else {
            Err(CryptoError::Mismatch)
        }
    }
}

fn secp_sign(k: &SigningKey, digest: &B256) -> Signature {
    let (sig, id) = k.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut bytes = sig.to_bytes().to_vec();
    bytes.push(id.to_byte());
    Signature {
        algorithm: AlgorithmId::Secp256k1Keccak,
        bytes: bytes.into(),
    }
}

fn address(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

fn fixture(domain: Domain) -> (B256, HybridKey, HybridSignature) {
    let k = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let digest = keccak256(hybrid_message(
        domain,
        AlgorithmId::Secp256k1Keccak.id(),
        ML_DSA_65,
        MSG,
    ));
    let pq_key = vec![0x42; pq_sizes(ML_DSA_65).unwrap().public_key];
    let key = HybridKey {
        classical: PublicKey {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: Bytes::copy_from_slice(address(&k).as_slice()),
        },
        pq_algorithm: ML_DSA_65,
        pq: pq_key.clone().into(),
    };
    let sig = HybridSignature {
        classical: secp_sign(&k, &digest),
        pq_algorithm: ML_DSA_65,
        pq: lab_sig(
            ML_DSA_65,
            &[],
            &hybrid_message(domain, AlgorithmId::Secp256k1Keccak.id(), ML_DSA_65, MSG),
            &pq_key,
        )
        .into(),
    };
    (digest, key, sig)
}

fn lab_active(id: u16) -> bool {
    id == ML_DSA_65
}

#[test]
fn nothing_is_active_in_this_build() {
    let (_d, key, sig) = fixture(Domain::VoteV2);
    for (id, _) in AlgorithmId::RESERVED_PQ {
        assert!(!never_active(id));
        assert!(AlgorithmId::from_id(id).is_err());
    }
    assert_eq!(
        verify_hybrid(
            &Secp256k1Verifier,
            &LabPq(ML_DSA_65),
            &never_active,
            Domain::VoteV2,
            MSG,
            &key,
            &sig
        ),
        Err(CryptoError::Reserved(ML_DSA_65))
    );
}

#[test]
fn leanxmss_id_is_reserved_in_the_hybrid_verifier() {
    let (_d, mut key, mut sig) = fixture(Domain::VoteV2);
    key.pq_algorithm = 0x0006;
    sig.pq_algorithm = 0x0006;
    assert_eq!(
        verify_hybrid(
            &Secp256k1Verifier,
            &LabPq(0x0006),
            &never_active,
            Domain::VoteV2,
            MSG,
            &key,
            &sig
        ),
        Err(CryptoError::Reserved(0x0006))
    );
}

#[test]
fn both_parts_must_verify_when_a_lab_rule_activates_the_id() {
    let pq = LabPq(ML_DSA_65);
    let (d, key, sig) = fixture(Domain::VoteV2);
    verify_hybrid(
        &Secp256k1Verifier,
        &pq,
        &lab_active,
        Domain::VoteV2,
        MSG,
        &key,
        &sig,
    )
    .unwrap();

    // the classical part alone is not enough
    let mut s = sig.clone();
    let mut b = s.pq.to_vec();
    b[0] ^= 1;
    s.pq = b.into();
    assert_eq!(
        verify_hybrid(
            &Secp256k1Verifier,
            &pq,
            &lab_active,
            Domain::VoteV2,
            MSG,
            &key,
            &s
        ),
        Err(CryptoError::Mismatch)
    );
    // nor the PQ part alone
    let mut s = sig.clone();
    s.classical = secp_sign(&SigningKey::from_slice(&[8u8; 32]).unwrap(), &d);
    assert_eq!(
        verify_hybrid(
            &Secp256k1Verifier,
            &pq,
            &lab_active,
            Domain::VoteV2,
            MSG,
            &key,
            &s
        ),
        Err(CryptoError::Mismatch)
    );
    // the domain is bound: a vote signature is not a timeout signature
    assert!(verify_hybrid(
        &Secp256k1Verifier,
        &pq,
        &lab_active,
        Domain::TimeoutV2,
        MSG,
        &key,
        &sig
    )
    .is_err());
    // the verifier, the key and the signature must name the same id
    assert!(verify_hybrid(
        &Secp256k1Verifier,
        &LabPq(0x0003),
        &|_| true,
        Domain::VoteV2,
        MSG,
        &key,
        &sig
    )
    .is_err());
    let mut k = key.clone();
    k.pq = k.pq.slice(1..);
    assert!(verify_hybrid(
        &Secp256k1Verifier,
        &pq,
        &lab_active,
        Domain::VoteV2,
        MSG,
        &k,
        &sig
    )
    .is_err());
    // ML-KEM is key establishment: never a signature id, even when "active"
    let mut s = sig.clone();
    s.pq_algorithm = ML_KEM_768;
    assert!(matches!(
        verify_hybrid(
            &Secp256k1Verifier,
            &pq,
            &|_| true,
            Domain::VoteV2,
            MSG,
            &key,
            &s
        ),
        Err(CryptoError::HybridEncoding(_))
    ));
}

const ALL_DOMAINS: [Domain; 16] = [
    Domain::TxLegacy,
    Domain::TxEip155,
    Domain::TxTyped,
    Domain::Eip7702Auth,
    Domain::SealV1,
    Domain::ValidatorV1,
    Domain::SealV2,
    Domain::VoteV2,
    Domain::TimeoutV2,
    Domain::SyncInfoV2,
    Domain::SignTx,
    Domain::Rlpx,
    Domain::Discv4,
    Domain::EnrV4,
    Domain::PersonalMessage,
    Domain::TypedData,
];
/// Every reserved scheme id, from the scheme table.
const PQ_IDS: [u16; xone_primitives::pq_scheme::SCHEMES.len()] = {
    let mut ids = [0; xone_primitives::pq_scheme::SCHEMES.len()];
    let mut i = 0;
    while i < ids.len() {
        ids[i] = xone_primitives::pq_scheme::SCHEMES[i].id;
        i += 1;
    }
    ids
};

/// Index of `d` in [`ALL_DOMAINS`]. The exhaustive `match` stops compiling when `Domain` gains a
/// variant, and `every_domain_is_listed_once` fails if the list omits one.
fn domain_index(d: Domain) -> usize {
    match d {
        Domain::TxLegacy => 0,
        Domain::TxEip155 => 1,
        Domain::TxTyped => 2,
        Domain::Eip7702Auth => 3,
        Domain::SealV1 => 4,
        Domain::ValidatorV1 => 5,
        Domain::SealV2 => 6,
        Domain::VoteV2 => 7,
        Domain::TimeoutV2 => 8,
        Domain::SyncInfoV2 => 9,
        Domain::SignTx => 10,
        Domain::Rlpx => 11,
        Domain::Discv4 => 12,
        Domain::EnrV4 => 13,
        Domain::PersonalMessage => 14,
        Domain::TypedData => 15,
    }
}

#[test]
fn every_domain_is_listed_once() {
    for (i, d) in ALL_DOMAINS.iter().enumerate() {
        assert_eq!(domain_index(*d), i);
    }
}

/// The classical part is `recover` plus an address compare, in every domain (secp256k1 ignores
/// it); a wrong address, a wrong preimage, a key of the wrong length (a former `PublicKey`
/// error) are refused.
#[test]
#[cfg_attr(miri, ignore = "libsecp256k1 is C, which miri cannot run")]
fn the_classical_part_is_recover_plus_an_address_compare() {
    let pq = LabPq(ML_DSA_65);
    for d in ALL_DOMAINS {
        let (_, key, sig) = fixture(d);
        let run = |m: &[u8], k: &HybridKey| {
            verify_hybrid(&Secp256k1Verifier, &pq, &lab_active, d, m, k, &sig)
        };
        assert_eq!(run(MSG, &key), Ok(()), "{d:?}");
        let mut k = key.clone();
        k.classical.bytes = Bytes::copy_from_slice(&[0u8; 20]);
        assert_eq!(run(MSG, &k), Err(CryptoError::Mismatch));
        k.classical.bytes = Bytes::copy_from_slice(&[0u8; 1952]);
        assert_eq!(run(MSG, &k), Err(CryptoError::Mismatch));
        // a wrong preimage fails the classical part first: the recovered address differs
        assert_eq!(run(b"other", &key), Err(CryptoError::Mismatch));
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

    /// The `(r, N - s, v ^ 1)` twin of a valid hybrid signature recovers the same signer, but
    /// the hybrid verifier refuses it (low-S, `docs/pq/pq-tx-type.md` section 2), for every
    /// domain and every reserved signature id. So are `s` out of `1..=N/2`, `v` outside {0, 1}
    /// and a classical part that is not 65 bytes. The low-S original still verifies.
    #[test]
    #[cfg_attr(miri, ignore = "libsecp256k1 is C, which miri cannot run")]
    fn a_high_s_or_bad_v_secp256k1_part_is_refused_for_every_domain_and_id(
        sk in proptest::prelude::any::<[u8; 32]>(),
        msg in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
        all_v_pair in 0usize..64,
        k in 1u64..=(1u64 << 32),
    ) {
        let key = SigningKey::from_slice(&sk);
        proptest::prop_assume!(key.is_ok());
        let key = key.unwrap();
        for (i, (domain, id)) in ALL_DOMAINS
            .iter()
            .flat_map(|d| PQ_IDS.iter().map(move |id| (*d, *id)))
            .enumerate()
        {
            let pq_key = vec![0x42; pq_sizes(id).unwrap().public_key];
            let digest = keccak256(hybrid_message(domain, AlgorithmId::Secp256k1Keccak.id(), id, &msg));
            let classical = secp_sign(&key, &digest);
            // the guard also refuses recovery ids 2 and 3
            proptest::prop_assume!(classical.bytes[64] <= 1);
            let low = classical.bytes.to_vec();
            let s = U256::from_be_slice(&low[32..64]);
            let mut high = low.clone();
            high[32..64].copy_from_slice(&(SECP256K1_N - s).to_be_bytes::<32>());
            high[64] ^= 1;
            // the twin is a valid ECDSA signature of the same signer: only the low-S rule tells them apart
            assert_eq!(ecrecover(&digest, &high), ecrecover(&digest, &low));
            assert_eq!(
                ecrecover(&digest, &high).unwrap().as_slice(),
                address(&key).as_slice()
            );
            let hk = HybridKey {
                classical: PublicKey {
                    algorithm: AlgorithmId::Secp256k1Keccak,
                    bytes: Bytes::copy_from_slice(address(&key).as_slice()),
                },
                pq_algorithm: id,
                pq: pq_key.clone().into(),
            };
            let sig = HybridSignature {
                classical: classical.clone(),
                pq_algorithm: id,
                pq: lab_sig(
                    id,
                    &[],
                    &hybrid_message(domain, AlgorithmId::Secp256k1Keccak.id(), id, &msg),
                    &pq_key,
                )
                .into(),
            };
            let pq = LabPq(id);
            let run = |classical_bytes: &[u8]| {
                let mut s = sig.clone();
                s.classical.bytes = Bytes::copy_from_slice(classical_bytes);
                verify_hybrid(
                    &Secp256k1Verifier,
                    &pq,
                    &|x| x == id,
                    domain,
                    &msg,
                    &hk,
                    &s,
                )
            };
            assert_eq!(run(&low), Ok(()), "{domain:?} {id:#06x}");
            assert_eq!(run(&high), Err(CryptoError::NotLowS), "twin {domain:?} {id:#06x}");

            let mut buf = low.clone();
            for v in [0u8, 1] {
                buf[64] = v;
                for bad_s in [
                    U256::ZERO,
                    SECP256K1_HALF_N + U256::from(1),
                    SECP256K1_N,
                    SECP256K1_N + U256::from(k),
                ] {
                    buf[32..64].copy_from_slice(&bad_s.to_be_bytes::<32>());
                    assert_eq!(run(&buf), Err(CryptoError::NotLowS), "s = {bad_s} v = {v}");
                }
            }
            assert_eq!(run(&low[..64]), Err(CryptoError::NotLowS), "64 bytes");
            if i == all_v_pair {
                let mut buf = low.clone();
                for v in 2..=255u8 {
                    buf[64] = v;
                    assert_eq!(run(&buf), Err(CryptoError::NotLowS), "v = {v}");
                }
            }
        }
    }
}

#[test]
fn the_encoding_is_strict_and_round_trips() {
    let (_, _, sig) = fixture(Domain::SealV2);
    let enc = sig.encode().unwrap();
    assert_eq!(enc.len(), hybrid_signature_len(ML_DSA_65).unwrap());
    assert_eq!(HybridSignature::decode(ML_DSA_65, &enc).unwrap(), sig);
    // truncated, trailing, a PQ id that is not a signature id, the id of another size
    assert!(HybridSignature::decode(ML_DSA_65, &enc[..enc.len() - 1]).is_err());
    assert!(HybridSignature::decode(ML_DSA_65, &[enc.as_slice(), &[0]].concat()).is_err());
    assert!(HybridSignature::decode(ML_KEM_768, &enc).is_err());
    assert!(HybridSignature::decode(0x0003, &enc).is_err());
    for n in 0..enc.len() {
        let _ = HybridSignature::decode(ML_DSA_65, &enc[..n]); // never panics
    }
}

/// A 3,374 B hybrid ML-DSA-65 signature is the 65 B classical part then the 3,309 B PQ part, and
/// `decode` returns exactly those parts for every reserved signature id.
#[test]
fn decode_splits_the_classical_part_from_the_pq_part_for_every_id() {
    assert_eq!(hybrid_signature_len(ML_DSA_65), Some(3_374));
    for id in PQ_IDS {
        let sizes = pq_sizes(id).unwrap();
        let enc: Vec<u8> = (0..CLASSICAL_SIG + sizes.signature)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let s = HybridSignature::decode(id, &enc).unwrap();
        assert_eq!(s.classical.algorithm, AlgorithmId::Secp256k1Keccak);
        assert_eq!(s.classical.bytes.as_ref(), &enc[..65]);
        assert_eq!(s.pq_algorithm, id);
        assert_eq!(s.pq.as_ref(), &enc[65..]);
        assert_eq!(s.encode().unwrap(), enc);
        assert!(HybridSignature::decode(id, &enc[..enc.len() - 1]).is_err());
        assert!(HybridSignature::decode(id, &[enc.as_slice(), &[0]].concat()).is_err());
    }
}

#[test]
fn encode_refuses_a_part_of_the_wrong_length() {
    let (_, _, sig) = fixture(Domain::VoteV2);
    let mut s = sig.clone();
    s.classical.bytes = Bytes::copy_from_slice(&[0; 64]);
    s.pq = Bytes::from(vec![0; 3_310]);
    assert!(s.encode().is_err());
    let mut s = sig.clone();
    s.pq = Bytes::from(vec![0; 3_310]);
    assert!(s.encode().is_err());
    let mut s = sig.clone();
    s.classical.bytes = Bytes::copy_from_slice(&[0; 64]);
    assert!(s.encode().is_err());
    let mut s = sig;
    s.pq_algorithm = ML_KEM_768;
    assert!(s.encode().is_err());
}

/// A mode 3 rotation from ML-DSA-65 to ML-DSA-87 (`docs/pq/pq-tx-type.md` section 2, hybrid
/// account): 3,309 + 4,627 + 65 = 8,001 B of `auth`, parsed into its three parts. The parts are
/// the current key's PQ signature, the new key's PQ signature and the secp256k1 signature.
#[test]
fn a_mode_3_rotation_auth_parses_into_its_three_parts() {
    let (old, new) = (
        pq_sizes(0x0002).unwrap().signature,
        pq_sizes(0x0003).unwrap().signature,
    );
    assert_eq!(old + new + CLASSICAL_SIG, 8_001);
    let auth: Vec<u8> = (0..8_001).map(|i| u8::try_from(i % 253).unwrap()).collect();
    let (cur, rest) = auth.split_at(old);
    let (next, secp) = rest.split_at(new);
    assert_eq!((cur.len(), next.len(), secp.len()), (3_309, 4_627, 65));
    // the classical part is the same 65 B a hybrid signature carries, so the parse is the same
    let hybrid = [secp, cur].concat();
    let s = HybridSignature::decode(0x0002, &hybrid).unwrap();
    assert_eq!(s.classical.bytes.as_ref(), secp);
    assert_eq!(s.pq.as_ref(), cur);
}

/// The body of `fuzz/fuzz_targets/pq_hybrid_decode.rs`: data[0] picks a reserved PQ id; a valid
/// encoding for it with (offset, xor) edits, or raw bytes if bit 7 is set. Nothing panics, and
/// whatever decodes encodes back to the same bytes at the exact hybrid length.
fn fuzz_body(data: &[u8]) {
    let check = |id: u16, input: &[u8]| {
        if let Ok(s) = HybridSignature::decode(id, input) {
            assert_eq!(s.pq_algorithm, id);
            assert_eq!(s.encode().as_deref(), Ok(input));
            assert_eq!(hybrid_signature_len(id), Some(input.len()));
        }
    };
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let id: u16 = PQ_IDS[usize::from(first) % PQ_IDS.len()];
    if first & 0x80 != 0 {
        check(id, rest);
        return;
    }
    let len = pq_sizes(id).unwrap().signature;
    let mut enc = vec![0x11; CLASSICAL_SIG];
    enc.extend(std::iter::repeat_n(0x22, len));
    if rest.is_empty() {
        // the unedited encoding is valid
        assert!(HybridSignature::decode(id, &enc).is_ok());
    }
    for t in rest.as_chunks::<3>().0 {
        let at = usize::from(u16::from_be_bytes([t[0], t[1]])) % enc.len();
        enc[at] ^= t[2];
    }
    check(id, &enc);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2048))]

    #[test]
    fn a_mutated_hybrid_encoding_never_panics_and_decodes_canonically(
        data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..60)
    ) {
        fuzz_body(&data);
    }
}

#[test]
fn each_reserved_pq_id_has_a_valid_fuzz_seed() {
    for id in 0u8..4 {
        fuzz_body(&[id]);
    }
}

/// The size impact of `docs/pq/hybrid.md`, pinned: bytes per hybrid signature, and what that
/// means for a 108-voter round and a 21-signature parent QC against ECDSA alone.
#[test]
fn size_impact_of_a_hybrid_signature() {
    let rows: Vec<(u16, usize, usize, usize)> = [0x0002u16, 0x0003, 0x0004, 0x0006]
        .iter()
        .map(|id| {
            let one = hybrid_signature_len(*id).unwrap();
            (*id, one, 108 * one, 21 * one)
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (0x0002, 3_374, 364_392, 70_854),
            (0x0003, 4_692, 506_736, 98_532),
            (0x0004, 7_921, 855_468, 166_341),
            (0x0006, 2_469, 266_652, 51_849),
        ]
    );
    // ECDSA today: 65 B, 7,020 B per 108-voter round, 1,365 B per 21-signature QC
    assert_eq!((108 * CLASSICAL_SIG, 21 * CLASSICAL_SIG), (7_020, 1_365));
    // the hybrid overhead over the PQ signature alone is the classical signature
    for id in [0x0002u16, 0x0003, 0x0004, 0x0006] {
        assert_eq!(
            hybrid_signature_len(id).unwrap() - pq_sizes(id).unwrap().signature,
            65
        );
    }
    assert_eq!(pq_sizes(ML_KEM_768), None);
    assert_eq!(hybrid_signature_len(0x0007), None);
}

/// `M'` layout, and a PQ part made over the bare message (the old rule) is refused.
#[test]
fn the_pq_part_signs_the_labelled_message_not_the_bare_one() {
    let m = hybrid_message(Domain::VoteV2, 1, ML_DSA_65, MSG);
    let tag = Domain::VoteV2.tag().as_bytes();
    let want = [
        b"xone-hybrid-v1".as_slice(),
        &[0, 1, 0, 2, u8::try_from(tag.len()).unwrap()],
        tag,
        MSG,
    ]
    .concat();
    assert_eq!(m, want);

    let (_, key, mut sig) = fixture(Domain::VoteV2);
    sig.pq = lab_sig(ML_DSA_65, Domain::VoteV2.tag().as_bytes(), MSG, &key.pq).into();
    assert_eq!(
        verify_hybrid(
            &Secp256k1Verifier,
            &LabPq(ML_DSA_65),
            &lab_active,
            Domain::VoteV2,
            MSG,
            &key,
            &sig
        ),
        Err(CryptoError::Mismatch)
    );
}
