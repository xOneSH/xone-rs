//! the sender workers recover a header seal into the signer cache ahead of import, so the
//! import thread's check is a lookup; a forged seal still does not give the real signer.
//! The QC signatures of a V2 header are warmed the same way; a bad QC is still refused.
//! One test: the cache and its counters are process-wide.
#![allow(clippy::unwrap_used, clippy::expect_used)] // tests: failure is a panic

use alloy_primitives::{keccak256, Address, Bytes, B256};
use k256::ecdsa::SigningKey;
use xone_consensus::v2::{cert, Error};
use xone_node::services::senders::Senders;
use xone_primitives::{signer_cache, BlockInfo, ExtraFieldsV2, Header, QuorumCert};

fn addr(key: &SigningKey) -> Address {
    let pk = key.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

fn sign(key: &SigningKey, digest: &B256) -> Bytes {
    let (sig, rec) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut raw = sig.to_bytes().to_vec();
    raw.push(rec.to_byte());
    raw.into()
}

/// A V2 header (unsealed) whose extra carries a QC of round 5 with `sigs` over `qc`'s digest.
fn with_qc(qc: &QuorumCert) -> Header {
    let extra = ExtraFieldsV2 {
        round: 6,
        quorum_cert: qc.clone(),
    };
    Header {
        number: 20,
        extra_data: extra.encode_extra().into(),
        ..Header::default()
    }
}

/// A V1 header of `number` sealed by `key`, and the key's address.
fn sealed(key: &SigningKey, number: u64) -> (Header, Address) {
    let mut h = Header {
        number,
        extra_data: Bytes::from(vec![0u8; 32 + 65]),
        ..Header::default()
    };
    let (sig, rec) = key
        .sign_prehash_recoverable(h.seal_hash().as_slice())
        .unwrap();
    let mut extra = vec![0u8; 32];
    extra.extend_from_slice(&sig.to_bytes());
    extra.push(rec.to_byte());
    h.extra_data = extra.into();
    (h, addr(key))
}

#[test]
fn seal_warmed_on_workers_is_a_lookup_on_import() {
    let key = SigningKey::from_slice(&[9u8; 32]).unwrap();
    // no worker threads: the job runs on the call, so the counters are settled when it returns
    let pool = Senders::with_threads(51, 0);

    let (h, who) = sealed(&key, 7);
    let (rec0, hits0) = signer_cache::stats();
    pool.warm_seal(h.clone(), None);
    assert_eq!(
        signer_cache::stats(),
        (rec0 + 1, hits0),
        "warm recovers once"
    );
    assert_eq!(h.v1_signer().unwrap(), who);
    assert_eq!(
        signer_cache::stats(),
        (rec0 + 1, hits0 + 1),
        "import finds it warmed"
    );

    // V2: the seal in `validator` over the V2 digest
    let mut v2 = Header {
        number: 10,
        ..Header::default()
    };
    let (sig, rec) = key
        .sign_prehash_recoverable(v2.v2_sig_hash_with(false).as_slice())
        .unwrap();
    let mut raw = sig.to_bytes().to_vec();
    raw.push(rec.to_byte());
    v2.validator = raw.into();
    pool.warm_seal(v2.clone(), Some(false));
    assert_eq!(signer_cache::stats(), (rec0 + 2, hits0 + 1));
    assert_eq!(v2.v2_signer_with(false).unwrap(), who);
    assert_eq!(signer_cache::stats(), (rec0 + 2, hits0 + 2));

    // a forged seal (another block's signature on this header) never yields the real signer
    let (mut bad, _) = sealed(&key, 8);
    bad.number = 9;
    pool.warm_seal(bad.clone(), None);
    assert_ne!(bad.v1_signer().ok(), Some(who));

    // V2 QC: three masternodes sign; the workers recover every signature, import only looks up
    let keys: Vec<SigningKey> = (1u8..=3)
        .map(|i| SigningKey::from_slice(&[i; 32]).unwrap())
        .collect();
    let masternodes: Vec<Address> = keys.iter().map(addr).collect();
    let mut qc = QuorumCert {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(7),
            round: 5,
            number: 19,
        },
        signatures: vec![],
        gap_number: 0,
    };
    let digest = cert::qc_digest(&qc);
    qc.signatures = keys.iter().map(|k| sign(k, &digest)).collect();
    let (rec1, hits1) = signer_cache::stats();
    // no seal in `validator`: the seal part fails (and caches nothing), the QC part still runs
    pool.warm_seal(with_qc(&qc), Some(false));
    assert_eq!(signer_cache::stats(), (rec1 + 3, hits1), "QC warmed");
    assert_eq!(cert::verify_qc(&qc, &masternodes, 0.667), Ok(()));
    assert_eq!(
        signer_cache::stats(),
        (rec1 + 3, hits1 + 3),
        "import finds the QC warmed"
    );

    // bad QC, warmed first: a signer outside the epoch is still refused
    let outsider = SigningKey::from_slice(&[4u8; 32]).unwrap();
    let mut bad = qc.clone();
    bad.signatures[2] = sign(&outsider, &digest);
    pool.warm_seal(with_qc(&bad), Some(false));
    assert_eq!(
        cert::verify_qc(&bad, &masternodes, 0.667),
        Err(Error::SignerNotMasternode(addr(&outsider)))
    );
    // a signature of another block (forged onto this QC) does not recover a masternode
    let other = cert::vote_digest(
        &BlockInfo {
            round: 4,
            ..qc.proposed_block_info.clone()
        },
        0,
    );
    let mut forged = qc.clone();
    forged.signatures[0] = sign(&keys[0], &other);
    pool.warm_seal(with_qc(&forged), Some(false));
    assert!(cert::verify_qc(&forged, &masternodes, 0.667).is_err());
    // the high-S twin of a warmed (cached) signature: the cache gives its signer, low-S still refuses
    let mut high = qc.clone();
    high.signatures[1] = high_s(&qc.signatures[1]);
    pool.warm_seal(with_qc(&high), Some(false));
    assert_eq!(
        cert::verify_qc(&high, &masternodes, 0.667),
        Err(Error::SignatureHighS)
    );
}

/// The same signature with `s` replaced by `n - s` and the recovery id flipped: it recovers the same
/// signer, and is refused by the low-S rule.
fn high_s(sig: &[u8]) -> Bytes {
    use k256::ecdsa::Signature;
    use k256::elliptic_curve::ops::Neg;
    let s = Signature::from_slice(&sig[..64]).unwrap();
    let hs = Signature::from_scalars(s.r(), s.s().neg()).unwrap();
    let mut raw = hs.to_bytes().to_vec();
    raw.push(sig[64] ^ 1);
    raw.into()
}
